// Noise NX handshake and transport through noise_sv2.
//
// A `Sv2SriNoise` is one connection.  It starts as a noise_sv2 Responder or
// Initiator, becomes a NoiseEngine once the handshake completes, and keeps
// the receive side reassembly state (the encrypted header is decrypted as
// soon as its 22 bytes arrive, then the whole payload is awaited).
//
// As in noise_sv2, a responder makes a fresh static key when it is created
// and signs a certificate valid from `now` for `cert_validity_secs` at every
// handshake.  There is nothing to renew.

use core::time::Duration;

use framing_sv2::header::Header;
use noise_sv2::{Initiator, NoiseEngine, Responder};
use secp256k1::XOnlyPublicKey;

use crate::aead_buf::SliceBuf;
use crate::ffi::{input, obj_mut, output, ret};
use crate::{
    SV2_SRI_ACT1_SIZE, SV2_SRI_ACT2_SIZE, SV2_SRI_AEAD_MAC_SIZE, SV2_SRI_ENCRYPTED_HEADER_SIZE, SV2_SRI_ERR_CERT,
    SV2_SRI_ERR_CRYPTO, SV2_SRI_ERR_INVALID, SV2_SRI_ERR_OVERFLOW, SV2_SRI_ERR_STATE, SV2_SRI_FRAME_HEADER_SIZE,
    SV2_SRI_MAX_ENCRYPTED_CHUNK, SV2_SRI_NEED_MORE, SV2_SRI_OK,
};

const MAX_PLAIN_CHUNK: usize = SV2_SRI_MAX_ENCRYPTED_CHUNK - SV2_SRI_AEAD_MAC_SIZE;

enum Role {
    Initiator(Box<Initiator>),
    Responder(Box<Responder>),
    Transport(NoiseEngine),
    Dead,
}

/// One Noise session.  Opaque to C.
pub struct Sv2SriNoise {
    role: Role,
    initiator_pinned: bool,
    act1_sent: bool,
    authenticated: bool,
    rx_have_header: bool,
    rx_header: [u8; SV2_SRI_FRAME_HEADER_SIZE],
    rx_payload_len: u32,
}

impl Sv2SriNoise {
    fn new(role: Role) -> Box<Self> {
        Box::new(Self {
            role,
            initiator_pinned: false,
            act1_sent: false,
            authenticated: false,
            rx_have_header: false,
            rx_header: [0; SV2_SRI_FRAME_HEADER_SIZE],
            rx_payload_len: 0,
        })
    }

    fn engine(&mut self) -> Result<&mut NoiseEngine, i32> {
        match &mut self.role {
            Role::Transport(e) => Ok(e),
            _ => Err(SV2_SRI_ERR_STATE),
        }
    }

    // A failed AEAD operation leaves the nonce sequence unusable.
    fn kill(&mut self, code: i32) -> i32 {
        self.role = Role::Dead;
        code
    }
}

/// Create a responder from the authority key pair (x-only public key and
/// secret key, 32 bytes each).  Returns NULL when they do not match.
/// Free with `sv2_sri_noise_free()`.
///
/// # Safety
/// `authority_pk` and `authority_sk` must each point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_responder_new(
    authority_pk: *const u8,
    authority_sk: *const u8,
    cert_validity_secs: u32,
) -> *mut Sv2SriNoise {
    // SAFETY: forwarded to the caller
    let (pk, sk) = match unsafe { (input(authority_pk, 32), input(authority_sk, 32)) } {
        (Ok(pk), Ok(sk)) => (pk, sk),
        _ => return core::ptr::null_mut(),
    };
    let (Ok(pk), Ok(sk)) = (<&[u8; 32]>::try_from(pk), <&[u8; 32]>::try_from(sk)) else {
        return core::ptr::null_mut();
    };
    if cert_validity_secs == 0 {
        return core::ptr::null_mut();
    }
    match Responder::from_authority_kp(pk, sk, Duration::from_secs(cert_validity_secs as u64)) {
        Ok(r) => Box::into_raw(Sv2SriNoise::new(Role::Responder(r))),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Create an initiator.  With `authority_pk` (32 bytes, x-only) the
/// responder's certificate must be signed by that key; with NULL any
/// responder is accepted.  Free with `sv2_sri_noise_free()`.
///
/// # Safety
/// `authority_pk` must be NULL or point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_initiator_new(authority_pk: *const u8) -> *mut Sv2SriNoise {
    let (initiator, pinned) = if authority_pk.is_null() {
        match Initiator::without_pk() {
            Ok(i) => (i, false),
            Err(_) => return core::ptr::null_mut(),
        }
    } else {
        // SAFETY: forwarded to the caller
        let Ok(pk) = (unsafe { input(authority_pk, 32) }) else {
            return core::ptr::null_mut();
        };
        match XOnlyPublicKey::from_slice(pk) {
            Ok(pk) => (Initiator::new(Some(pk)), true),
            Err(_) => return core::ptr::null_mut(),
        }
    };
    let mut n = Sv2SriNoise::new(Role::Initiator(initiator));
    n.initiator_pinned = pinned;
    Box::into_raw(n)
}

/// Release a session and the keys it holds.  NULL is ignored.
///
/// # Safety
/// `n` must be NULL or a pointer from one of the `_new` functions, not
/// freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_free(n: *mut Sv2SriNoise) {
    if !n.is_null() {
        // SAFETY: the pointer came from Box::into_raw
        drop(unsafe { Box::from_raw(n) });
    }
}

/// Initiator: write act 1 (64 bytes) to send.
///
/// # Safety
/// `n` must be a live session and `out` must point at 64 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_initiator_step0(n: *mut Sv2SriNoise, out: *mut u8) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (n, out) = unsafe { (obj_mut(n)?, output(out, SV2_SRI_ACT1_SIZE)?) };
        let Role::Initiator(i) = &mut n.role else {
            return Err(SV2_SRI_ERR_STATE);
        };
        if n.act1_sent {
            return Err(SV2_SRI_ERR_STATE);
        }
        match i.step_0() {
            Ok(act1) => {
                out.copy_from_slice(&act1);
                n.act1_sent = true;
                Ok(SV2_SRI_OK)
            }
            Err(_) => Err(n.kill(SV2_SRI_ERR_CRYPTO)),
        }
    })())
}

/// Responder: consume act 1 (64 bytes) and write act 2 (234 bytes) to
/// send.  The certificate inside is valid from `now` (unix seconds).  On
/// success the session is in transport mode.
///
/// # Safety
/// `n` must be a live session, `act1` must point at 64 readable bytes and
/// `act2_out` at 234 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_responder_step1(
    n: *mut Sv2SriNoise,
    act1: *const u8,
    now: u32,
    act2_out: *mut u8,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (n, act1, out) = unsafe {
            (
                obj_mut(n)?,
                input(act1, SV2_SRI_ACT1_SIZE)?,
                output(act2_out, SV2_SRI_ACT2_SIZE)?,
            )
        };
        let Role::Responder(r) = &mut n.role else {
            return Err(SV2_SRI_ERR_STATE);
        };
        let mut theirs = [0u8; SV2_SRI_ACT1_SIZE];
        theirs.copy_from_slice(act1);
        match r.step_1_with_now_rng(theirs, now, &mut rand::thread_rng()) {
            Ok((act2, engine)) => {
                out.copy_from_slice(&act2);
                n.role = Role::Transport(engine);
                Ok(SV2_SRI_OK)
            }
            Err(_) => Err(n.kill(SV2_SRI_ERR_CRYPTO)),
        }
    })())
}

/// Initiator: consume act 2 (234 bytes).  `now` (unix seconds) is checked
/// against the certificate's validity.  `SV2_SRI_ERR_CERT` means the
/// responder could not be authenticated with the pinned authority key.
///
/// # Safety
/// `n` must be a live session and `act2` must point at 234 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_initiator_step2(n: *mut Sv2SriNoise, act2: *const u8, now: u32) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (n, act2) = unsafe { (obj_mut(n)?, input(act2, SV2_SRI_ACT2_SIZE)?) };
        if !n.act1_sent {
            return Err(SV2_SRI_ERR_STATE);
        }
        let Role::Initiator(i) = &mut n.role else {
            return Err(SV2_SRI_ERR_STATE);
        };
        let mut msg = [0u8; SV2_SRI_ACT2_SIZE];
        msg.copy_from_slice(act2);
        match i.step_2_with_now(msg, now) {
            Ok(engine) => {
                n.role = Role::Transport(engine);
                n.authenticated = n.initiator_pinned;
                Ok(SV2_SRI_OK)
            }
            Err(noise_sv2::Error::InvalidCertificate(_)) => Err(n.kill(SV2_SRI_ERR_CERT)),
            Err(noise_sv2::Error::Aead(_)) => Err(n.kill(SV2_SRI_ERR_CRYPTO)),
            Err(_) => Err(n.kill(SV2_SRI_ERR_INVALID)),
        }
    })())
}

/// Whether the handshake has completed and frames can be exchanged.
///
/// # Safety
/// `n` must be NULL or a live session.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_is_transport(n: *const Sv2SriNoise) -> bool {
    // SAFETY: forwarded to the caller
    matches!(
        unsafe { n.as_ref() },
        Some(Sv2SriNoise {
            role: Role::Transport(_),
            ..
        })
    )
}

/// Initiator: whether the responder's certificate was verified against a
/// pinned authority key (false when the initiator was created without one).
///
/// # Safety
/// `n` must be NULL or a live session.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_is_authenticated(n: *const Sv2SriNoise) -> bool {
    // SAFETY: forwarded to the caller
    unsafe { n.as_ref() }.is_some_and(|n| n.authenticated)
}

/// Ciphertext bytes that follow an encrypted header announcing
/// `payload_len` plaintext bytes.
#[no_mangle]
pub extern "C" fn sv2_sri_noise_encrypted_payload_size(payload_len: u32) -> u32 {
    let chunks = (payload_len as usize).div_ceil(MAX_PLAIN_CHUNK);
    (payload_len as usize + chunks * SV2_SRI_AEAD_MAC_SIZE) as u32
}

/// Wire size of a plaintext frame of `frame_len` bytes (header included),
/// or 0 when `frame_len` is shorter than a header.
#[no_mangle]
pub extern "C" fn sv2_sri_noise_encrypted_frame_size(frame_len: u32) -> u32 {
    if (frame_len as usize) < SV2_SRI_FRAME_HEADER_SIZE {
        return 0;
    }
    SV2_SRI_ENCRYPTED_HEADER_SIZE as u32
        + sv2_sri_noise_encrypted_payload_size(frame_len - SV2_SRI_FRAME_HEADER_SIZE as u32)
}

/// Encrypt one complete plaintext frame (header and payload, as the
/// `_encode` functions write it) into `out`: the header becomes 22 bytes,
/// the payload is encrypted in chunks of at most 65519 bytes, each with
/// its own tag.  Returns the bytes written.  Any failure after the first
/// nonce is used ends the session.
///
/// # Safety
/// `n` must be a live session, `frame` must point at `frame_len` readable
/// bytes and `out` at `out_cap` writable bytes, not overlapping `frame`.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_encrypt_frame(
    n: *mut Sv2SriNoise,
    frame: *const u8,
    frame_len: u32,
    out: *mut u8,
    out_cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (n, frame, out) = unsafe {
            (
                obj_mut(n)?,
                input(frame, frame_len as usize)?,
                output(out, out_cap as usize)?,
            )
        };
        let engine = n.engine()?;
        let header = Header::from_bytes(frame).map_err(|_| SV2_SRI_ERR_INVALID)?;
        if header.payload_length() != frame.len() - SV2_SRI_FRAME_HEADER_SIZE {
            return Err(SV2_SRI_ERR_INVALID);
        }
        let total = sv2_sri_noise_encrypted_frame_size(frame_len) as usize;
        if total > out.len() {
            return Err(SV2_SRI_ERR_OVERFLOW);
        }

        let mut failed = false;
        out[..SV2_SRI_FRAME_HEADER_SIZE].copy_from_slice(&frame[..SV2_SRI_FRAME_HEADER_SIZE]);
        let mut piece = SliceBuf::new(&mut out[..SV2_SRI_ENCRYPTED_HEADER_SIZE], SV2_SRI_FRAME_HEADER_SIZE);
        failed |= engine.encrypt(&mut piece).is_err();

        let mut pos_out = SV2_SRI_ENCRYPTED_HEADER_SIZE;
        for chunk in frame[SV2_SRI_FRAME_HEADER_SIZE..].chunks(MAX_PLAIN_CHUNK) {
            if failed {
                break;
            }
            let end = pos_out + chunk.len() + SV2_SRI_AEAD_MAC_SIZE;
            out[pos_out..pos_out + chunk.len()].copy_from_slice(chunk);
            let mut piece = SliceBuf::new(&mut out[pos_out..end], chunk.len());
            failed |= engine.encrypt(&mut piece).is_err();
            pos_out = end;
        }
        if failed {
            return Err(n.kill(SV2_SRI_ERR_CRYPTO));
        }
        Ok(total as i32)
    })())
}

/// Incremental decryption from a byte stream.  Feed whatever has arrived:
///
/// - `SV2_SRI_OK`: one plaintext frame (header and payload) is in `out`,
///   `*out_len` bytes long, and `*consumed` input bytes were used;
/// - `SV2_SRI_NEED_MORE`: `*consumed` bytes were used (the decrypted header
///   is kept in the session) and the caller should drop them and wait;
/// - negative: fatal, the session is dead.
///
/// A header announcing more than `out_cap` bytes of frame fails with
/// `SV2_SRI_ERR_OVERFLOW` before any of the payload is read, which is how a
/// caller bounds what one connection can make it buffer.
///
/// # Safety
/// `n` must be a live session, `input_buf` must point at `in_len` readable
/// bytes, `out` at `out_cap` writable bytes not overlapping it, and
/// `out_len` and `consumed` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_noise_read_frame(
    n: *mut Sv2SriNoise,
    input_buf: *const u8,
    in_len: u32,
    out: *mut u8,
    out_cap: u32,
    out_len: *mut u32,
    consumed: *mut u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (n, mut inp, out, out_len, consumed) = unsafe {
            (
                obj_mut(n)?,
                input(input_buf, in_len as usize)?,
                output(out, out_cap as usize)?,
                obj_mut(out_len)?,
                obj_mut(consumed)?,
            )
        };
        *out_len = 0;
        *consumed = 0;
        n.engine()?;

        if !n.rx_have_header {
            if inp.len() < SV2_SRI_ENCRYPTED_HEADER_SIZE {
                return Ok(SV2_SRI_NEED_MORE);
            }
            let mut h = [0u8; SV2_SRI_ENCRYPTED_HEADER_SIZE];
            h.copy_from_slice(&inp[..SV2_SRI_ENCRYPTED_HEADER_SIZE]);
            let mut piece = SliceBuf::new(&mut h, SV2_SRI_ENCRYPTED_HEADER_SIZE);
            if n.engine()?.decrypt(&mut piece).is_err() {
                return Err(n.kill(SV2_SRI_ERR_CRYPTO));
            }
            let header = match Header::from_bytes(&h[..SV2_SRI_FRAME_HEADER_SIZE]) {
                Ok(header) => header,
                Err(_) => return Err(n.kill(SV2_SRI_ERR_INVALID)),
            };
            n.rx_header.copy_from_slice(&h[..SV2_SRI_FRAME_HEADER_SIZE]);
            n.rx_payload_len = header.payload_length() as u32;
            n.rx_have_header = true;
            *consumed = SV2_SRI_ENCRYPTED_HEADER_SIZE as u32;
            inp = &inp[SV2_SRI_ENCRYPTED_HEADER_SIZE..];
        }

        let payload_len = n.rx_payload_len as usize;
        if SV2_SRI_FRAME_HEADER_SIZE + payload_len > out.len() {
            return Err(n.kill(SV2_SRI_ERR_OVERFLOW));
        }
        let enc_len = sv2_sri_noise_encrypted_payload_size(n.rx_payload_len) as usize;
        if inp.len() < enc_len {
            return Ok(SV2_SRI_NEED_MORE);
        }

        out[..SV2_SRI_FRAME_HEADER_SIZE].copy_from_slice(&n.rx_header);
        let mut pos_out = SV2_SRI_FRAME_HEADER_SIZE;
        let engine = n.engine()?;
        let mut failed = false;
        for ct in inp[..enc_len].chunks(SV2_SRI_MAX_ENCRYPTED_CHUNK) {
            let pt_len = ct.len() - SV2_SRI_AEAD_MAC_SIZE;
            if pos_out + ct.len() <= out.len() {
                // decrypt in place in the caller's buffer
                out[pos_out..pos_out + ct.len()].copy_from_slice(ct);
                let mut piece = SliceBuf::new(&mut out[pos_out..pos_out + ct.len()], ct.len());
                failed |= engine.decrypt(&mut piece).is_err();
            } else {
                // a chunk ending less than a tag's length before the end of
                // `out` has no room there for its tag
                let mut piece = ct.to_vec();
                failed |= engine.decrypt(&mut piece).is_err();
                if !failed {
                    out[pos_out..pos_out + pt_len].copy_from_slice(&piece);
                }
            }
            if failed {
                break;
            }
            pos_out += pt_len;
        }
        if failed {
            return Err(n.kill(SV2_SRI_ERR_CRYPTO));
        }
        n.rx_have_header = false;
        *consumed += enc_len as u32;
        *out_len = pos_out as u32;
        Ok(SV2_SRI_OK)
    })())
}
