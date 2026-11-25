// Certificates, from both ends:
//
// - any 74 bytes as a certificate, with any two keys and any time, checked
//   as a server checks the one it was given;
// - the same bytes in a responder: it sends them as they are, and a miner
//   that pins the authority takes them exactly when the check does;
// - a certificate signed with a secret key, a static key and a period the
//   input chooses: once signed it verifies for those keys at both ends of
//   its period, and for nothing else the input offers.
//
// Nothing may panic, and the three must agree with each other.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use sv2_sri::*;

/// A key pair the target owns, so that some inputs reach a valid signature.
fn own() -> &'static ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    static KEYS: OnceLock<([u8; 32], [u8; 32], [u8; 32], [u8; 32])> = OnceLock::new();
    KEYS.get_or_init(|| {
        let (mut ask, mut apk, mut ssk, mut spk) = ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
        unsafe {
            assert_eq!(
                sv2_sri_authority_keypair_generate(ask.as_mut_ptr(), apk.as_mut_ptr()),
                SV2_SRI_OK
            );
            assert_eq!(
                sv2_sri_authority_keypair_generate(ssk.as_mut_ptr(), spk.as_mut_ptr()),
                SV2_SRI_OK
            );
        }
        (ask, apk, ssk, spk)
    })
}

fn u32_at(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

unsafe fn verify(certificate: &[u8], static_pk: &[u8; 32], authority_pk: &[u8; 32], now: u32) -> i32 {
    let r = unsafe { sv2_sri_certificate_verify(certificate.as_ptr(), static_pk.as_ptr(), authority_pk.as_ptr(), now) };
    assert!(
        r == SV2_SRI_OK || r == SV2_SRI_ERR_CERT || r == SV2_SRI_ERR_INVALID,
        "verify returned {r}"
    );
    r
}

/// A responder on `static_sk` that presents `certificate` to a miner that
/// pins `authority_pk`: what the miner makes of it at `now`.
unsafe fn present(static_sk: &[u8; 32], certificate: &[u8], authority_pk: &[u8; 32], now: u32) -> i32 {
    unsafe {
        let server = sv2_sri_noise_responder_new(static_sk.as_ptr(), certificate.as_ptr());
        let miner = sv2_sri_noise_initiator_new(authority_pk.as_ptr());
        assert!(!server.is_null() && !miner.is_null());
        let (mut act1, mut act2) = ([0u8; SV2_SRI_ACT1_SIZE], [0u8; SV2_SRI_ACT2_SIZE]);
        assert_eq!(sv2_sri_noise_initiator_step0(miner, act1.as_mut_ptr()), SV2_SRI_OK);
        // the responder checks nothing: it always answers
        assert_eq!(
            sv2_sri_noise_responder_step1(server, act1.as_ptr(), act2.as_mut_ptr()),
            SV2_SRI_OK
        );
        let r = sv2_sri_noise_initiator_step2(miner, act2.as_ptr(), now);
        assert!(r == SV2_SRI_OK || r == SV2_SRI_ERR_CERT, "step 2 returned {r}");
        assert_eq!(sv2_sri_noise_is_transport(miner), r == SV2_SRI_OK);
        assert_eq!(sv2_sri_noise_is_authenticated(miner), r == SV2_SRI_OK);
        sv2_sri_noise_free(server);
        sv2_sri_noise_free(miner);
        r
    }
}

fuzz_target!(|data: &[u8]| {
    let (own_ask, own_apk, own_ssk, own_spk) = own();
    if data.len() < 1 + SV2_SRI_CERTIFICATE_SIZE + 32 + 32 + 4 {
        return;
    }
    let (mode, data) = (data[0], &data[1..]);
    let (certificate, data) = data.split_at(SV2_SRI_CERTIFICATE_SIZE);
    let a: [u8; 32] = data[..32].try_into().unwrap();
    let b: [u8; 32] = data[32..64].try_into().unwrap();
    let now = u32_at(&data[64..68]);
    unsafe {
        if mode & 1 == 0 {
            // any bytes, any keys: as public keys they are valid about
            // half the time
            verify(certificate, &a, &b, now);
            // and against the keys of a real server, whose static key is
            // the one the miner learns in the handshake
            let checked = verify(certificate, own_spk, own_apk, now);
            assert_ne!(checked, SV2_SRI_ERR_INVALID);
            assert_eq!(present(own_ssk, certificate, own_apk, now), checked);
        } else {
            // sign: `a` as the authority's secret key or the target's own,
            // `b` as the static public key or the target's own
            let (ask, apk) = if mode & 2 == 0 {
                (&a, None)
            } else {
                (own_ask, Some(own_apk))
            };
            let spk = if mode & 4 == 0 { &b } else { own_spk };
            let (from, until) = (u32_at(&certificate[..4]), u32_at(&certificate[4..8]));
            let mut out = [0u8; SV2_SRI_CERTIFICATE_SIZE];
            let signed = sv2_sri_certificate_sign(ask.as_ptr(), spk.as_ptr(), from, until, out.as_mut_ptr());
            assert!(
                signed == SV2_SRI_OK || signed == SV2_SRI_ERR_INVALID,
                "sign returned {signed}"
            );
            if signed != SV2_SRI_OK {
                assert_eq!(out, [0u8; SV2_SRI_CERTIFICATE_SIZE]);
                return;
            }
            assert!(from <= until);
            assert_eq!(out[..2], [0, 0]);
            assert_eq!(u32_at(&out[2..6]), from);
            assert_eq!(u32_at(&out[6..10]), until);
            let mut derived = [0u8; 32];
            let apk = match apk {
                Some(pk) => pk,
                None => {
                    assert_eq!(sv2_sri_authority_pubkey(ask.as_ptr(), derived.as_mut_ptr()), SV2_SRI_OK);
                    &derived
                }
            };
            // good at both ends of its period, and inside the leeway only
            assert_eq!(verify(&out, spk, apk, from), SV2_SRI_OK);
            assert_eq!(verify(&out, spk, apk, until), SV2_SRI_OK);
            let inside = now >= from.saturating_sub(SV2_SRI_CERTIFICATE_TIME_LEEWAY)
                && now <= until.saturating_add(SV2_SRI_CERTIFICATE_TIME_LEEWAY);
            let want = if inside { SV2_SRI_OK } else { SV2_SRI_ERR_CERT };
            assert_eq!(verify(&out, spk, apk, now), want);
            // one flipped bit anywhere and it is no certificate of theirs
            let bit = u32_at(&certificate[8..12]) as usize % (SV2_SRI_CERTIFICATE_SIZE * 8);
            let mut altered = out;
            altered[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(verify(&altered, spk, apk, from), SV2_SRI_ERR_CERT);
            // the server that holds the static key presents it
            if mode & 4 != 0 {
                assert_eq!(present(own_ssk, &out, apk, now), want);
            }
        }
    }
});
