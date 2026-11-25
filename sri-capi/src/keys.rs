// Keys and certificates: generating a key, deriving its public key, the
// base58 text form SRI tools print for an authority public key
// (key_utils::Secp256k1PublicKey), and the certificate an authority issues
// for a server's static key (noise_sv2::SignatureNoiseMessage).
//
// Three keys take part in a handshake.  The authority key is the
// operator's: miners pin its public key, and its secret signs
// certificates.  A server's static key is the one a certificate names:
// the server holds its secret and proves it in the handshake.  The
// ephemeral keys are noise_sv2's own.  Only the first two appear here, and
// they are the same kind of key: any secp256k1 secret key and its x-only
// public key.

use core::ffi::{c_char, CStr};
use core::str::FromStr;

use key_utils::Secp256k1PublicKey;
use noise_sv2::SignatureNoiseMessage;
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

use crate::ffi::{guard, input, output, ret};
use crate::{
    SV2_SRI_CERTIFICATE_SIZE, SV2_SRI_ERR_CERT, SV2_SRI_ERR_INTERNAL, SV2_SRI_ERR_INVALID, SV2_SRI_ERR_OVERFLOW,
    SV2_SRI_OK,
};

fn xonly_of(sk: &SecretKey) -> [u8; 32] {
    let secp = Secp256k1::signing_only();
    Keypair::from_secret_key(&secp, sk).x_only_public_key().0.serialize()
}

/// Generate a new authority key: a 32 byte secret key and its 32 byte
/// x-only public key, which is what miners pin.  A server's static key is
/// made the same way: its secret goes to `sv2_sri_noise_responder_new()`
/// and its public key to `sv2_sri_certificate_sign()`.
///
/// # Safety
/// `sk_out` and `pk_out` must each point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_authority_keypair_generate(sk_out: *mut u8, pk_out: *mut u8) -> i32 {
    guard(SV2_SRI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (sk_out, pk_out) = unsafe { (output(sk_out, 32)?, output(pk_out, 32)?) };
            let sk = SecretKey::new(&mut rand::thread_rng());
            sk_out.copy_from_slice(&sk.secret_bytes());
            pk_out.copy_from_slice(&xonly_of(&sk));
            Ok(SV2_SRI_OK)
        })())
    })
}

/// Check an authority secret key and derive its x-only public key.  The
/// same for a static secret key and the public key its certificate names.
///
/// # Safety
/// `sk` must point at 32 readable bytes and `pk_out` at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_authority_pubkey(sk: *const u8, pk_out: *mut u8) -> i32 {
    guard(SV2_SRI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (sk, pk_out) = unsafe { (input(sk, 32)?, output(pk_out, 32)?) };
            let sk = SecretKey::from_slice(sk).map_err(|_| SV2_SRI_ERR_INVALID)?;
            pk_out.copy_from_slice(&xonly_of(&sk));
            Ok(SV2_SRI_OK)
        })())
    })
}

/// Write the base58check text form of an x-only authority public key into
/// `out`, NUL terminated.  Returns the string length without the NUL.
///
/// # Safety
/// `pk` must point at 32 readable bytes and `out` at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_authority_pubkey_to_base58(pk: *const u8, out: *mut c_char, cap: usize) -> i32 {
    guard(SV2_SRI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            // c_char is i8 on some targets and u8 on others (aarch64 Linux)
            let (pk, out) = unsafe { (input(pk, 32)?, output(out.cast::<u8>(), cap)?) };
            let pk = XOnlyPublicKey::from_slice(pk).map_err(|_| SV2_SRI_ERR_INVALID)?;
            let text = Secp256k1PublicKey(pk).to_string();
            if text.len() + 1 > out.len() {
                return Err(SV2_SRI_ERR_OVERFLOW);
            }
            out[..text.len()].copy_from_slice(text.as_bytes());
            out[text.len()] = 0;
            Ok(text.len() as i32)
        })())
    })
}

/// Parse the base58check text form back into the 32 byte x-only key.
///
/// # Safety
/// `text` must be a NUL terminated string and `pk_out` must point at 32
/// writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_authority_pubkey_from_base58(text: *const c_char, pk_out: *mut u8) -> i32 {
    guard(SV2_SRI_ERR_INTERNAL, || {
        ret((|| {
            if text.is_null() {
                return Err(SV2_SRI_ERR_INVALID);
            }
            // SAFETY: forwarded to the caller
            let (text, pk_out) = unsafe { (CStr::from_ptr(text), output(pk_out, 32)?) };
            let text = text.to_str().map_err(|_| SV2_SRI_ERR_INVALID)?;
            let pk = Secp256k1PublicKey::from_str(text).map_err(|_| SV2_SRI_ERR_INVALID)?;
            pk_out.copy_from_slice(&pk.0.serialize());
            Ok(SV2_SRI_OK)
        })())
    })
}

/// Issue a certificate: the authority's statement that the server holding
/// the static key `static_pk` speaks for it from `valid_from` to
/// `not_valid_after` (unix seconds, both included).  This is the one
/// operation that needs the authority's secret key, so it belongs where
/// that key is kept, not on the host that serves miners: the server is
/// given its static secret key and the certificate, and nothing else.
///
/// `authority_sk` is the authority's 32 byte secret key and `static_pk`
/// the server's 32 byte x-only static public key
/// (`sv2_sri_authority_pubkey()` of its static secret key).
/// `certificate_out` receives `SV2_SRI_CERTIFICATE_SIZE` (74) bytes, the
/// SIGNATURE_NOISE_MESSAGE of the handshake: version 0, the two times, and
/// a BIP-340 signature over them and the static public key.  Nothing in it
/// is secret.  It is valid for that static key and that authority only.
///
/// An initiator accepts it while its own clock is between the two times,
/// `SV2_SRI_CERTIFICATE_TIME_LEEWAY` seconds either way, so start the
/// period a little in the past if the miners' clocks may be behind.  The
/// period is also the only revocation there is: keep it short and issue a
/// new certificate, for a new static key, before it ends.
///
/// Returns `SV2_SRI_OK`, or `SV2_SRI_ERR_INVALID` for a key that is not
/// valid, a period that ends before it starts, or a NULL argument.
///
/// # Safety
/// `authority_sk` and `static_pk` must each be NULL or point at 32 readable
/// bytes, and `certificate_out` must be NULL or point at 74 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_certificate_sign(
    authority_sk: *const u8,
    static_pk: *const u8,
    valid_from: u32,
    not_valid_after: u32,
    certificate_out: *mut u8,
) -> i32 {
    guard(SV2_SRI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (authority_sk, static_pk, out) = unsafe {
                (
                    input(authority_sk, 32)?,
                    input(static_pk, 32)?,
                    output(certificate_out, SV2_SRI_CERTIFICATE_SIZE)?,
                )
            };
            // the crate would sign it, and no initiator would ever take it
            if valid_from > not_valid_after {
                return Err(SV2_SRI_ERR_INVALID);
            }
            let static_pk = XOnlyPublicKey::from_slice(static_pk).map_err(|_| SV2_SRI_ERR_INVALID)?;
            let mut authority = Keypair::from_seckey_slice(&Secp256k1::signing_only(), authority_sk)
                .map_err(|_| SV2_SRI_ERR_INVALID)?;
            let certificate = SignatureNoiseMessage::sign(valid_from, not_valid_after, &static_pk, &authority);
            authority.non_secure_erase();
            out.copy_from_slice(&<[u8; SV2_SRI_CERTIFICATE_SIZE]>::from(certificate));
            Ok(SV2_SRI_OK)
        })())
    })
}

/// Check a certificate the way an initiator does in the handshake: it must
/// be of the version noise_sv2 knows (0), `now` (unix seconds) must be
/// inside its validity period, give or take
/// `SV2_SRI_CERTIFICATE_TIME_LEEWAY` seconds, and its signature over that
/// period and `static_pk` must verify under `authority_pk`.
///
/// A server calls this on the certificate it was given, with the public
/// key of its own static key, before it serves with it and again as time
/// passes: `sv2_sri_noise_responder_new()` checks nothing, so a
/// certificate that is wrong or has run out would otherwise only show as
/// miners dropping the connection after act 2.
///
/// `certificate` is `SV2_SRI_CERTIFICATE_SIZE` (74) bytes; `static_pk` and
/// `authority_pk` are 32 byte x-only public keys.  Returns `SV2_SRI_OK`
/// when an initiator that pins `authority_pk` would accept the certificate
/// at `now`, `SV2_SRI_ERR_CERT` when it would not, and
/// `SV2_SRI_ERR_INVALID` for a key that is not a valid x-only public key
/// or a NULL argument.
///
/// # Safety
/// `certificate` must be NULL or point at 74 readable bytes, and
/// `static_pk` and `authority_pk` must each be NULL or point at 32 readable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_certificate_verify(
    certificate: *const u8,
    static_pk: *const u8,
    authority_pk: *const u8,
    now: u32,
) -> i32 {
    guard(SV2_SRI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (certificate, static_pk, authority_pk) = unsafe {
                (
                    input(certificate, SV2_SRI_CERTIFICATE_SIZE)?,
                    input(static_pk, 32)?,
                    input(authority_pk, 32)?,
                )
            };
            let certificate =
                <[u8; SV2_SRI_CERTIFICATE_SIZE]>::try_from(certificate).map_err(|_| SV2_SRI_ERR_INVALID)?;
            let static_pk = XOnlyPublicKey::from_slice(static_pk).map_err(|_| SV2_SRI_ERR_INVALID)?;
            let authority_pk = XOnlyPublicKey::from_slice(authority_pk).map_err(|_| SV2_SRI_ERR_INVALID)?;
            if SignatureNoiseMessage::from(certificate).verify_with_now(&static_pk, &authority_pk, now) {
                Ok(SV2_SRI_OK)
            } else {
                Err(SV2_SRI_ERR_CERT)
            }
        })())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SV2_SRI_CERTIFICATE_TIME_LEEWAY;

    const FROM: u32 = 1_760_000_000;
    const UNTIL: u32 = FROM + 3600;

    fn keypair() -> ([u8; 32], [u8; 32]) {
        let (mut sk, mut pk) = ([0u8; 32], [0u8; 32]);
        assert_eq!(
            unsafe { sv2_sri_authority_keypair_generate(sk.as_mut_ptr(), pk.as_mut_ptr()) },
            SV2_SRI_OK
        );
        (sk, pk)
    }

    fn sign(authority_sk: &[u8; 32], static_pk: &[u8; 32], from: u32, until: u32) -> [u8; SV2_SRI_CERTIFICATE_SIZE] {
        let mut certificate = [0u8; SV2_SRI_CERTIFICATE_SIZE];
        assert_eq!(
            unsafe {
                sv2_sri_certificate_sign(
                    authority_sk.as_ptr(),
                    static_pk.as_ptr(),
                    from,
                    until,
                    certificate.as_mut_ptr(),
                )
            },
            SV2_SRI_OK
        );
        certificate
    }

    fn verify(
        certificate: &[u8; SV2_SRI_CERTIFICATE_SIZE],
        static_pk: &[u8; 32],
        authority_pk: &[u8; 32],
        now: u32,
    ) -> i32 {
        unsafe { sv2_sri_certificate_verify(certificate.as_ptr(), static_pk.as_ptr(), authority_pk.as_ptr(), now) }
    }

    #[test]
    fn a_certificate_verifies_for_its_keys_inside_its_period() {
        let (authority_sk, authority_pk) = keypair();
        let (_, static_pk) = keypair();
        let certificate = sign(&authority_sk, &static_pk, FROM, UNTIL);

        // the layout of the handshake: version 0, the two times, the signature
        assert_eq!(certificate[..2], [0, 0]);
        assert_eq!(certificate[2..6], FROM.to_le_bytes());
        assert_eq!(certificate[6..10], UNTIL.to_le_bytes());

        let leeway = SV2_SRI_CERTIFICATE_TIME_LEEWAY;
        for now in [FROM - leeway, FROM, FROM + 1800, UNTIL, UNTIL + leeway] {
            assert_eq!(
                verify(&certificate, &static_pk, &authority_pk, now),
                SV2_SRI_OK,
                "at {now}"
            );
        }
        // not valid yet, and expired
        for now in [0, FROM - leeway - 1, UNTIL + leeway + 1, u32::MAX] {
            assert_eq!(
                verify(&certificate, &static_pk, &authority_pk, now),
                SV2_SRI_ERR_CERT,
                "at {now}"
            );
        }
    }

    #[test]
    fn a_certificate_is_refused_for_other_keys_or_once_altered() {
        let (authority_sk, authority_pk) = keypair();
        let (_, other_authority_pk) = keypair();
        let (_, static_pk) = keypair();
        let (_, other_static_pk) = keypair();
        let certificate = sign(&authority_sk, &static_pk, FROM, UNTIL);
        let now = FROM + 60;
        assert_eq!(verify(&certificate, &static_pk, &authority_pk, now), SV2_SRI_OK);

        // another authority, and a certificate for another static key
        assert_eq!(
            verify(&certificate, &static_pk, &other_authority_pk, now),
            SV2_SRI_ERR_CERT
        );
        assert_eq!(
            verify(&certificate, &other_static_pk, &authority_pk, now),
            SV2_SRI_ERR_CERT
        );
        // a version this crate does not know
        let mut altered = certificate;
        altered[0] = 1;
        assert_eq!(verify(&altered, &static_pk, &authority_pk, now), SV2_SRI_ERR_CERT);
        // a longer life than the authority signed for
        let mut altered = certificate;
        altered[6..10].copy_from_slice(&(UNTIL + 86_400).to_le_bytes());
        assert_eq!(verify(&altered, &static_pk, &authority_pk, now), SV2_SRI_ERR_CERT);
        // every bit of the signature counts
        for bit in [0usize, 255, 256, 511] {
            let mut altered = certificate;
            altered[10 + bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                verify(&altered, &static_pk, &authority_pk, now),
                SV2_SRI_ERR_CERT,
                "bit {bit}"
            );
        }
    }

    #[test]
    fn the_period_may_be_one_second_or_reach_the_end_of_time() {
        let (authority_sk, authority_pk) = keypair();
        let (_, static_pk) = keypair();
        let certificate = sign(&authority_sk, &static_pk, FROM, FROM);
        assert_eq!(verify(&certificate, &static_pk, &authority_pk, FROM), SV2_SRI_OK);
        let certificate = sign(&authority_sk, &static_pk, 0, u32::MAX);
        for now in [0, FROM, u32::MAX] {
            assert_eq!(verify(&certificate, &static_pk, &authority_pk, now), SV2_SRI_OK);
        }
    }

    #[test]
    fn bad_arguments_are_refused_not_signed() {
        let (authority_sk, authority_pk) = keypair();
        let (_, static_pk) = keypair();
        let mut out = [0xa5u8; SV2_SRI_CERTIFICATE_SIZE];
        // neither is a key: zero is no secret key, and 2^256 - 1 is past the field
        let (zero, ones) = ([0u8; 32], [0xffu8; 32]);
        unsafe {
            let sign = |sk: *const u8, pk: *const u8, from: u32, until: u32, out: *mut u8| {
                sv2_sri_certificate_sign(sk, pk, from, until, out)
            };
            let null = core::ptr::null();
            assert_eq!(
                sign(zero.as_ptr(), static_pk.as_ptr(), FROM, UNTIL, out.as_mut_ptr()),
                SV2_SRI_ERR_INVALID
            );
            assert_eq!(
                sign(authority_sk.as_ptr(), ones.as_ptr(), FROM, UNTIL, out.as_mut_ptr()),
                SV2_SRI_ERR_INVALID
            );
            // a period that ends before it starts
            assert_eq!(
                sign(authority_sk.as_ptr(), static_pk.as_ptr(), UNTIL, FROM, out.as_mut_ptr()),
                SV2_SRI_ERR_INVALID
            );
            assert_eq!(
                sign(null, static_pk.as_ptr(), FROM, UNTIL, out.as_mut_ptr()),
                SV2_SRI_ERR_INVALID
            );
            assert_eq!(
                sign(authority_sk.as_ptr(), null, FROM, UNTIL, out.as_mut_ptr()),
                SV2_SRI_ERR_INVALID
            );
            assert_eq!(
                sign(
                    authority_sk.as_ptr(),
                    static_pk.as_ptr(),
                    FROM,
                    UNTIL,
                    core::ptr::null_mut()
                ),
                SV2_SRI_ERR_INVALID
            );
            // nothing was written
            assert_eq!(out, [0xa5u8; SV2_SRI_CERTIFICATE_SIZE]);

            let certificate = self::sign(&authority_sk, &static_pk, FROM, UNTIL);
            let verify = |c: *const u8, s: *const u8, a: *const u8| sv2_sri_certificate_verify(c, s, a, FROM);
            assert_eq!(
                verify(certificate.as_ptr(), ones.as_ptr(), authority_pk.as_ptr()),
                SV2_SRI_ERR_INVALID
            );
            assert_eq!(
                verify(certificate.as_ptr(), static_pk.as_ptr(), ones.as_ptr()),
                SV2_SRI_ERR_INVALID
            );
            assert_eq!(
                verify(null, static_pk.as_ptr(), authority_pk.as_ptr()),
                SV2_SRI_ERR_INVALID
            );
            assert_eq!(
                verify(certificate.as_ptr(), null, authority_pk.as_ptr()),
                SV2_SRI_ERR_INVALID
            );
            assert_eq!(
                verify(certificate.as_ptr(), static_pk.as_ptr(), null),
                SV2_SRI_ERR_INVALID
            );
        }
    }

    // A certificate noise_sv2 itself signs, as SRI's own tools do, is the
    // one this API signs: same bytes but for the signature's nonce, and
    // each verifies where the other does.
    #[test]
    fn it_is_the_certificate_noise_sv2_signs() {
        let (authority_sk, authority_pk) = keypair();
        let (_, static_pk) = keypair();
        let secp = Secp256k1::new();
        let authority = Keypair::from_seckey_slice(&secp, &authority_sk).unwrap();
        let x_only = XOnlyPublicKey::from_slice(&static_pk).unwrap();
        let theirs: [u8; SV2_SRI_CERTIFICATE_SIZE] =
            SignatureNoiseMessage::sign(FROM, UNTIL, &x_only, &authority).into();
        let ours = sign(&authority_sk, &static_pk, FROM, UNTIL);
        assert_eq!(theirs[..10], ours[..10]);
        assert_eq!(verify(&theirs, &static_pk, &authority_pk, FROM), SV2_SRI_OK);
        assert!(SignatureNoiseMessage::from(ours).verify_with_now(
            &x_only,
            &XOnlyPublicKey::from_slice(&authority_pk).unwrap(),
            FROM
        ));
    }
}
