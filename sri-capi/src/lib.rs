//! sv2_sri: a C API over the Stratum V2 Reference Implementation crates.
//!
//! OCEAN's plan for Stratum V2 in DATUM Gateway asks for "a C library built
//! and released by SRI from its Rust crates".  This is a prototype of that
//! library, cut to what a pool-side SV2 server needs today:
//!
//! - the Noise NX handshake as responder (and as initiator, for tests and
//!   benchmarks), with the authority key and certificate handling of
//!   `noise_sv2`;
//! - transport encryption and decryption of whole frames, chunked as the
//!   spec requires, through `noise_sv2::NoiseEngine`;
//! - frame headers through `framing_sv2`;
//! - encoding and decoding of the common and mining messages through
//!   `binary_sv2`, `common_messages_sv2` and `mining_sv2`.
//!
//! Memory rules, which hold for every function here:
//!
//! - Buffers are owned by the caller.  Encoders write into a caller buffer
//!   of a given capacity, decoders read a caller buffer.
//! - Decoded variable length fields (`Sv2SriBytes`) point into the payload
//!   the caller passed in and are valid as long as that buffer is.
//! - The only Rust allocation a caller ever holds is a `Sv2SriNoise`, from
//!   `sv2_sri_noise_responder_new()` or `sv2_sri_noise_initiator_new()`,
//!   released with `sv2_sri_noise_free()`.  The crates allocate internally
//!   while they work; none of it outlives a call.
//!
//! Every function returns `SV2_SRI_OK` (0), a positive byte count where the
//! documentation says so, or one of the negative `SV2_SRI_ERR_*` codes.  The
//! codes have the same values as sv2.cc's `SV2_*` codes, so a C shim can
//! pass them through.

#![deny(unsafe_op_in_unsafe_fn)]

mod aead_buf;
mod ffi;
mod frame;
mod keys;
mod msg;
mod noise;
mod util;

pub use ffi::Sv2SriBytes;
pub use frame::*;
pub use keys::*;
pub use msg::*;
pub use noise::*;
pub use util::*;

/// Success
pub const SV2_SRI_OK: i32 = 0;
/// `sv2_sri_noise_read_frame()`: more input is needed
pub const SV2_SRI_NEED_MORE: i32 = 1;
/// Input ended before the message did
pub const SV2_SRI_ERR_TRUNCATED: i32 = -1;
/// Output buffer too small, or a frame larger than the caller allows
pub const SV2_SRI_ERR_OVERFLOW: i32 = -2;
/// Malformed or out of spec value, or a NULL argument
pub const SV2_SRI_ERR_INVALID: i32 = -3;
/// AEAD, ECDH or signature failure
pub const SV2_SRI_ERR_CRYPTO: i32 = -4;
/// The call does not fit the handshake state
pub const SV2_SRI_ERR_STATE: i32 = -5;
/// The responder's certificate did not verify against the pinned authority key
pub const SV2_SRI_ERR_CERT: i32 = -7;
/// Bytes left over after the last field of a message
pub const SV2_SRI_ERR_TRAILING: i32 = -8;

/// Plain SV2 frame header: extension_type (u16), msg_type (u8), msg_length (u24)
pub const SV2_SRI_FRAME_HEADER_SIZE: usize = 6;
/// AEAD tag appended to every encrypted piece
pub const SV2_SRI_AEAD_MAC_SIZE: usize = 16;
/// Encrypted frame header on the wire
pub const SV2_SRI_ENCRYPTED_HEADER_SIZE: usize = 22;
/// Largest encrypted chunk of payload
pub const SV2_SRI_MAX_ENCRYPTED_CHUNK: usize = 65535;
/// Handshake act 1 (initiator to responder): ElligatorSwift ephemeral key
pub const SV2_SRI_ACT1_SIZE: usize = 64;
/// Handshake act 2 (responder to initiator): e, encrypted s, encrypted certificate
pub const SV2_SRI_ACT2_SIZE: usize = 234;
/// Size of the base58 text form of an authority public key, NUL included
pub const SV2_SRI_AUTHORITY_BASE58_MAX: usize = 64;

// cbindgen only sees literals, so tie each one to the crate it comes from.
const _: () = {
    assert!(SV2_SRI_FRAME_HEADER_SIZE == framing_sv2::SV2_FRAME_HEADER_SIZE);
    assert!(SV2_SRI_AEAD_MAC_SIZE == noise_sv2::AEAD_MAC_LEN);
    assert!(SV2_SRI_ENCRYPTED_HEADER_SIZE == framing_sv2::SV2_FRAME_HEADER_SIZE + noise_sv2::AEAD_MAC_LEN);
    assert!(SV2_SRI_MAX_ENCRYPTED_CHUNK == framing_sv2::SV2_FRAME_CHUNK_SIZE);
    assert!(SV2_SRI_ACT1_SIZE == noise_sv2::ELLSWIFT_ENCODING_SIZE);
    assert!(SV2_SRI_ACT2_SIZE == noise_sv2::INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE);
};
