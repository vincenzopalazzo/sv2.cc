// Common and mining messages through binary_sv2, common_messages_sv2 and
// mining_sv2, framed with framing_sv2.
//
// Each message has a C struct and two functions:
//
//   sv2_sri_<message>_encode(const struct *m, uint8_t *out, uint32_t cap)
//       writes one complete frame (header with the message type and the
//       channel_msg bit the subprotocol crate assigns, then the payload)
//       and returns its length;
//
//   sv2_sri_<message>_decode(uint8_t *payload, uint32_t len, struct *out)
//       decodes the payload that follows a frame header.  The payload must
//       hold exactly one message (SV2_SRI_ERR_TRAILING otherwise).  Byte
//       fields in `out` point into `payload`.  binary_sv2 decodes from a
//       mutable slice, so the pointer is not const, but the bytes are never
//       written.

use binary_sv2::{GetSize, Seq0255, Seq064K, Str0255, Sv2Option, B032, B064K, U256};
use common_messages_sv2::{
    ChannelEndpointChanged, Protocol, Reconnect, SetupConnection, SetupConnectionError, SetupConnectionSuccess,
};
use framing_sv2::framing::{EncodableFrame, MessageFrame};
use mining_sv2::{
    CloseChannel, NewExtendedMiningJob, NewMiningJob, OpenExtendedMiningChannel, OpenExtendedMiningChannelSuccess,
    OpenMiningChannelError, OpenStandardMiningChannel, OpenStandardMiningChannelSuccess, SetExtranoncePrefix,
    SetGroupChannel, SetNewPrevHash, SetTarget, SubmitSharesError, SubmitSharesExtended, SubmitSharesStandard,
    SubmitSharesSuccess, UpdateChannel, UpdateChannelError,
};

use crate::ffi::{binary_err, obj, obj_mut, output, ret, Sv2SriBytes};
use crate::{SV2_SRI_ERR_INVALID, SV2_SRI_ERR_OVERFLOW, SV2_SRI_ERR_TRAILING, SV2_SRI_OK};

/////////////////////////////////
// Plumbing
/////////////////////////////////

fn encode<T: binary_sv2::Serialize + GetSize>(
    msg: T,
    msg_type: u8,
    channel_bit: bool,
    out: *mut u8,
    cap: u32,
) -> Result<i32, i32> {
    let frame = MessageFrame::from_message(msg, msg_type, 0, channel_bit).map_err(|_| SV2_SRI_ERR_INVALID)?;
    let len = frame.encoded_length();
    // SAFETY: the extern caller vouches for `cap` writable bytes at `out`
    let out = unsafe { output(out, cap as usize)? };
    if len > out.len() {
        return Err(SV2_SRI_ERR_OVERFLOW);
    }
    frame.encode_into(&mut out[..len]).map_err(|_| SV2_SRI_ERR_INVALID)?;
    Ok(len as i32)
}

/// # Safety
/// `payload` must point at `len` bytes that are valid, and not otherwise
/// borrowed, for `'a`.
unsafe fn decode<'a, T: binary_sv2::Decodable<'a> + GetSize>(payload: *mut u8, len: u32) -> Result<T, i32> {
    // SAFETY: forwarded to the caller
    let buf = unsafe { output(payload, len as usize)? };
    let msg: T = binary_sv2::from_bytes(buf).map_err(binary_err)?;
    if msg.get_size() != len as usize {
        return Err(SV2_SRI_ERR_TRAILING);
    }
    Ok(msg)
}

/// # Safety
/// `b` must describe readable memory that outlives `'a`.
unsafe fn str0255<'a>(b: &Sv2SriBytes) -> Result<Str0255<'a>, i32> {
    // SAFETY: forwarded to the caller
    let s: &'a [u8] = unsafe { b.as_slice()? };
    Str0255::try_from(s).map_err(|_| SV2_SRI_ERR_INVALID)
}

/// # Safety
/// `b` must describe readable memory that outlives `'a`.
unsafe fn b032<'a>(b: &Sv2SriBytes) -> Result<B032<'a>, i32> {
    // SAFETY: forwarded to the caller
    let s: &'a [u8] = unsafe { b.as_slice()? };
    B032::try_from(s).map_err(|_| SV2_SRI_ERR_INVALID)
}

/// # Safety
/// `b` must describe readable memory that outlives `'a`.
unsafe fn b064k<'a>(b: &Sv2SriBytes) -> Result<B064K<'a>, i32> {
    // SAFETY: forwarded to the caller
    let s: &'a [u8] = unsafe { b.as_slice()? };
    B064K::try_from(s).map_err(|_| SV2_SRI_ERR_INVALID)
}

fn u256(a: &[u8; 32]) -> Result<U256<'_>, i32> {
    U256::try_from(&a[..]).map_err(|_| SV2_SRI_ERR_INVALID)
}

fn view(b: &[u8]) -> Sv2SriBytes {
    Sv2SriBytes::from_slice(b)
}

fn copy32(dst: &mut [u8; 32], src: &U256<'_>) {
    dst.copy_from_slice(src.as_bytes());
}

/////////////////////////////////
// Common messages
/////////////////////////////////

/// SetupConnection (0x00)
#[repr(C)]
pub struct Sv2SriSetupConnection {
    pub protocol: u8,
    pub min_version: u16,
    pub max_version: u16,
    pub flags: u32,
    pub endpoint_host: Sv2SriBytes,
    pub endpoint_port: u16,
    pub vendor: Sv2SriBytes,
    pub hardware_version: Sv2SriBytes,
    pub firmware: Sv2SriBytes,
    pub device_id: Sv2SriBytes,
}

/// SetupConnection.Success (0x01)
#[repr(C)]
pub struct Sv2SriSetupConnectionSuccess {
    pub used_version: u16,
    pub flags: u32,
}

/// SetupConnection.Error (0x02)
#[repr(C)]
pub struct Sv2SriSetupConnectionError {
    pub flags: u32,
    pub error_code: Sv2SriBytes,
}

/// ChannelEndpointChanged (0x03)
#[repr(C)]
pub struct Sv2SriChannelEndpointChanged {
    pub channel_id: u32,
}

/// Reconnect (0x04)
#[repr(C)]
pub struct Sv2SriReconnect {
    pub new_host: Sv2SriBytes,
    pub new_port: u16,
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_setup_connection_encode(
    m: *const Sv2SriSetupConnection,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte views come from the caller's struct
        let msg = unsafe {
            SetupConnection {
                protocol: Protocol::try_from(m.protocol).map_err(|_| SV2_SRI_ERR_INVALID)?,
                min_version: m.min_version,
                max_version: m.max_version,
                flags: m.flags,
                endpoint_host: str0255(&m.endpoint_host)?,
                endpoint_port: m.endpoint_port,
                vendor: str0255(&m.vendor)?,
                hardware_version: str0255(&m.hardware_version)?,
                firmware: str0255(&m.firmware)?,
                device_id: str0255(&m.device_id)?,
            }
        };
        encode(
            msg,
            common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION,
            common_messages_sv2::CHANNEL_BIT_SETUP_CONNECTION,
            out,
            cap,
        )
    })())
}

/// SRI rejects a protocol other than mining, job declaration or template
/// distribution as a malformed message.
///
/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_setup_connection_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSetupConnection,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SetupConnection>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriSetupConnection {
            protocol: msg.protocol as u8,
            min_version: msg.min_version,
            max_version: msg.max_version,
            flags: msg.flags,
            endpoint_host: view(msg.endpoint_host.as_bytes()),
            endpoint_port: msg.endpoint_port,
            vendor: view(msg.vendor.as_bytes()),
            hardware_version: view(msg.hardware_version.as_bytes()),
            firmware: view(msg.firmware.as_bytes()),
            device_id: view(msg.device_id.as_bytes()),
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_setup_connection_success_encode(
    m: *const Sv2SriSetupConnectionSuccess,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        let msg = SetupConnectionSuccess {
            used_version: m.used_version,
            flags: m.flags,
        };
        encode(
            msg,
            common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS,
            common_messages_sv2::CHANNEL_BIT_SETUP_CONNECTION_SUCCESS,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_setup_connection_success_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSetupConnectionSuccess,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SetupConnectionSuccess>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriSetupConnectionSuccess {
            used_version: msg.used_version,
            flags: msg.flags,
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_setup_connection_error_encode(
    m: *const Sv2SriSetupConnectionError,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = SetupConnectionError {
            flags: m.flags,
            error_code: unsafe { str0255(&m.error_code)? },
        };
        encode(
            msg,
            common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_ERROR,
            common_messages_sv2::CHANNEL_BIT_SETUP_CONNECTION_ERROR,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_setup_connection_error_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSetupConnectionError,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SetupConnectionError>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriSetupConnectionError {
            flags: msg.flags,
            error_code: view(msg.error_code.as_bytes()),
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_channel_endpoint_changed_encode(
    m: *const Sv2SriChannelEndpointChanged,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        let msg = ChannelEndpointChanged {
            channel_id: m.channel_id,
        };
        encode(
            msg,
            common_messages_sv2::MESSAGE_TYPE_CHANNEL_ENDPOINT_CHANGED,
            common_messages_sv2::CHANNEL_BIT_CHANNEL_ENDPOINT_CHANGED,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_channel_endpoint_changed_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriChannelEndpointChanged,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<ChannelEndpointChanged>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriChannelEndpointChanged {
            channel_id: msg.channel_id,
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_reconnect_encode(m: *const Sv2SriReconnect, out: *mut u8, cap: u32) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = Reconnect {
            new_host: unsafe { str0255(&m.new_host)? },
            new_port: m.new_port,
        };
        encode(
            msg,
            common_messages_sv2::MESSAGE_TYPE_RECONNECT,
            common_messages_sv2::CHANNEL_BIT_RECONNECT,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_reconnect_decode(payload: *mut u8, len: u32, out: *mut Sv2SriReconnect) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<Reconnect>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriReconnect {
            new_host: view(msg.new_host.as_bytes()),
            new_port: msg.new_port,
        };
        Ok(SV2_SRI_OK)
    })())
}

/////////////////////////////////
// Mining protocol: channels
/////////////////////////////////

/// OpenStandardMiningChannel (0x10)
#[repr(C)]
pub struct Sv2SriOpenStandardMiningChannel {
    pub request_id: u32,
    pub user_identity: Sv2SriBytes,
    pub nominal_hash_rate: f32,
    pub max_target: [u8; 32],
}

/// OpenStandardMiningChannel.Success (0x11)
#[repr(C)]
pub struct Sv2SriOpenStandardMiningChannelSuccess {
    pub request_id: u32,
    pub channel_id: u32,
    pub target: [u8; 32],
    pub extranonce_prefix: Sv2SriBytes,
    pub group_channel_id: u32,
}

/// OpenMiningChannel.Error (0x12)
#[repr(C)]
pub struct Sv2SriOpenMiningChannelError {
    pub request_id: u32,
    pub error_code: Sv2SriBytes,
}

/// OpenExtendedMiningChannel (0x13)
#[repr(C)]
pub struct Sv2SriOpenExtendedMiningChannel {
    pub request_id: u32,
    pub user_identity: Sv2SriBytes,
    pub nominal_hash_rate: f32,
    pub max_target: [u8; 32],
    pub min_extranonce_size: u16,
}

/// OpenExtendedMiningChannel.Success (0x14)
#[repr(C)]
pub struct Sv2SriOpenExtendedMiningChannelSuccess {
    pub request_id: u32,
    pub channel_id: u32,
    pub target: [u8; 32],
    pub extranonce_size: u16,
    pub extranonce_prefix: Sv2SriBytes,
    pub group_channel_id: u32,
}

/// UpdateChannel (0x16)
#[repr(C)]
pub struct Sv2SriUpdateChannel {
    pub channel_id: u32,
    pub nominal_hash_rate: f32,
    pub maximum_target: [u8; 32],
}

/// UpdateChannel.Error (0x17)
#[repr(C)]
pub struct Sv2SriUpdateChannelError {
    pub channel_id: u32,
    pub error_code: Sv2SriBytes,
}

/// CloseChannel (0x18)
#[repr(C)]
pub struct Sv2SriCloseChannel {
    pub channel_id: u32,
    pub reason_code: Sv2SriBytes,
}

/// SetExtranoncePrefix (0x19)
#[repr(C)]
pub struct Sv2SriSetExtranoncePrefix {
    pub channel_id: u32,
    pub extranonce_prefix: Sv2SriBytes,
}

/// SetTarget (0x21)
#[repr(C)]
pub struct Sv2SriSetTarget {
    pub channel_id: u32,
    pub maximum_target: [u8; 32],
}

/// SetGroupChannel (0x25).  `channel_ids` is `channel_ids_count` little
/// endian u32 values.
#[repr(C)]
pub struct Sv2SriSetGroupChannel {
    pub group_channel_id: u32,
    pub channel_ids_count: u16,
    pub channel_ids: Sv2SriBytes,
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_standard_mining_channel_encode(
    m: *const Sv2SriOpenStandardMiningChannel,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = OpenStandardMiningChannel {
            request_id: m.request_id,
            user_identity: unsafe { str0255(&m.user_identity)? },
            nominal_hash_rate: m.nominal_hash_rate,
            max_target: u256(&m.max_target)?,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL,
            mining_sv2::CHANNEL_BIT_OPEN_STANDARD_MINING_CHANNEL,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_standard_mining_channel_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriOpenStandardMiningChannel,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<OpenStandardMiningChannel>(payload, len)?, obj_mut(out)?) };
        out.request_id = msg.request_id;
        out.user_identity = view(msg.user_identity.as_bytes());
        out.nominal_hash_rate = msg.nominal_hash_rate;
        copy32(&mut out.max_target, &msg.max_target);
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_standard_mining_channel_success_encode(
    m: *const Sv2SriOpenStandardMiningChannelSuccess,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = OpenStandardMiningChannelSuccess {
            request_id: m.request_id,
            channel_id: m.channel_id,
            target: u256(&m.target)?,
            extranonce_prefix: unsafe { b032(&m.extranonce_prefix)? },
            group_channel_id: m.group_channel_id,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
            mining_sv2::CHANNEL_BIT_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_standard_mining_channel_success_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriOpenStandardMiningChannelSuccess,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<OpenStandardMiningChannelSuccess>(payload, len)?, obj_mut(out)?) };
        out.request_id = msg.request_id;
        out.channel_id = msg.channel_id;
        copy32(&mut out.target, &msg.target);
        out.extranonce_prefix = view(msg.extranonce_prefix.as_bytes());
        out.group_channel_id = msg.group_channel_id;
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_mining_channel_error_encode(
    m: *const Sv2SriOpenMiningChannelError,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = OpenMiningChannelError {
            request_id: m.request_id,
            error_code: unsafe { str0255(&m.error_code)? },
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR,
            mining_sv2::CHANNEL_BIT_OPEN_MINING_CHANNEL_ERROR,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_mining_channel_error_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriOpenMiningChannelError,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<OpenMiningChannelError>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriOpenMiningChannelError {
            request_id: msg.request_id,
            error_code: view(msg.error_code.as_bytes()),
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_extended_mining_channel_encode(
    m: *const Sv2SriOpenExtendedMiningChannel,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = OpenExtendedMiningChannel {
            request_id: m.request_id,
            user_identity: unsafe { str0255(&m.user_identity)? },
            nominal_hash_rate: m.nominal_hash_rate,
            max_target: u256(&m.max_target)?,
            min_extranonce_size: m.min_extranonce_size,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL,
            mining_sv2::CHANNEL_BIT_OPEN_EXTENDED_MINING_CHANNEL,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_extended_mining_channel_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriOpenExtendedMiningChannel,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<OpenExtendedMiningChannel>(payload, len)?, obj_mut(out)?) };
        out.request_id = msg.request_id;
        out.user_identity = view(msg.user_identity.as_bytes());
        out.nominal_hash_rate = msg.nominal_hash_rate;
        copy32(&mut out.max_target, &msg.max_target);
        out.min_extranonce_size = msg.min_extranonce_size;
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_extended_mining_channel_success_encode(
    m: *const Sv2SriOpenExtendedMiningChannelSuccess,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = OpenExtendedMiningChannelSuccess {
            request_id: m.request_id,
            channel_id: m.channel_id,
            target: u256(&m.target)?,
            extranonce_size: m.extranonce_size,
            extranonce_prefix: unsafe { b032(&m.extranonce_prefix)? },
            group_channel_id: m.group_channel_id,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
            mining_sv2::CHANNEL_BIT_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_open_extended_mining_channel_success_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriOpenExtendedMiningChannelSuccess,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<OpenExtendedMiningChannelSuccess>(payload, len)?, obj_mut(out)?) };
        out.request_id = msg.request_id;
        out.channel_id = msg.channel_id;
        copy32(&mut out.target, &msg.target);
        out.extranonce_size = msg.extranonce_size;
        out.extranonce_prefix = view(msg.extranonce_prefix.as_bytes());
        out.group_channel_id = msg.group_channel_id;
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_update_channel_encode(m: *const Sv2SriUpdateChannel, out: *mut u8, cap: u32) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        let msg = UpdateChannel {
            channel_id: m.channel_id,
            nominal_hash_rate: m.nominal_hash_rate,
            max_target: u256(&m.maximum_target)?,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL,
            mining_sv2::CHANNEL_BIT_UPDATE_CHANNEL,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_update_channel_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriUpdateChannel,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<UpdateChannel>(payload, len)?, obj_mut(out)?) };
        out.channel_id = msg.channel_id;
        out.nominal_hash_rate = msg.nominal_hash_rate;
        copy32(&mut out.maximum_target, &msg.max_target);
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_update_channel_error_encode(
    m: *const Sv2SriUpdateChannelError,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = UpdateChannelError {
            channel_id: m.channel_id,
            error_code: unsafe { str0255(&m.error_code)? },
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL_ERROR,
            mining_sv2::CHANNEL_BIT_UPDATE_CHANNEL_ERROR,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_update_channel_error_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriUpdateChannelError,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<UpdateChannelError>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriUpdateChannelError {
            channel_id: msg.channel_id,
            error_code: view(msg.error_code.as_bytes()),
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_close_channel_encode(m: *const Sv2SriCloseChannel, out: *mut u8, cap: u32) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = CloseChannel {
            channel_id: m.channel_id,
            reason_code: unsafe { str0255(&m.reason_code)? },
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_CLOSE_CHANNEL,
            mining_sv2::CHANNEL_BIT_CLOSE_CHANNEL,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_close_channel_decode(payload: *mut u8, len: u32, out: *mut Sv2SriCloseChannel) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<CloseChannel>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriCloseChannel {
            channel_id: msg.channel_id,
            reason_code: view(msg.reason_code.as_bytes()),
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_set_extranonce_prefix_encode(
    m: *const Sv2SriSetExtranoncePrefix,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = SetExtranoncePrefix {
            channel_id: m.channel_id,
            extranonce_prefix: unsafe { b032(&m.extranonce_prefix)? },
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_SET_EXTRANONCE_PREFIX,
            mining_sv2::CHANNEL_BIT_SET_EXTRANONCE_PREFIX,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_set_extranonce_prefix_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSetExtranoncePrefix,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SetExtranoncePrefix>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriSetExtranoncePrefix {
            channel_id: msg.channel_id,
            extranonce_prefix: view(msg.extranonce_prefix.as_bytes()),
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_set_target_encode(m: *const Sv2SriSetTarget, out: *mut u8, cap: u32) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        let msg = SetTarget {
            channel_id: m.channel_id,
            target: u256(&m.maximum_target)?,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_SET_TARGET,
            mining_sv2::CHANNEL_BIT_SET_TARGET,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_set_target_decode(payload: *mut u8, len: u32, out: *mut Sv2SriSetTarget) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SetTarget>(payload, len)?, obj_mut(out)?) };
        out.channel_id = msg.channel_id;
        copy32(&mut out.maximum_target, &msg.target);
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_set_group_channel_encode(
    m: *const Sv2SriSetGroupChannel,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let raw = unsafe { m.channel_ids.as_slice()? };
        if raw.len() != m.channel_ids_count as usize * 4 {
            return Err(SV2_SRI_ERR_INVALID);
        }
        let ids: Vec<u32> = raw
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let msg = SetGroupChannel {
            group_channel_id: m.group_channel_id,
            channel_ids: Seq064K::new(ids).map_err(|_| SV2_SRI_ERR_INVALID)?,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_SET_GROUP_CHANNEL,
            mining_sv2::CHANNEL_BIT_SET_GROUP_CHANNEL,
            out,
            cap,
        )
    })())
}

/// `channel_ids` points at the ids inside `payload`; mining_sv2 decodes
/// them into its own vector, which does not outlive the call.
///
/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_set_group_channel_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSetGroupChannel,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SetGroupChannel>(payload, len)?, obj_mut(out)?) };
        let count = msg.channel_ids.len();
        // group_channel_id (u32) and the u16 count come first; the decode
        // above has checked the layout
        let ids_offset = 4 + 2;
        out.group_channel_id = msg.group_channel_id;
        out.channel_ids_count = count as u16;
        out.channel_ids = if count == 0 {
            Sv2SriBytes::EMPTY
        } else {
            Sv2SriBytes {
                // SAFETY: inside the payload, whose length decode checked
                data: unsafe { payload.add(ids_offset) },
                len: (count * 4) as u32,
            }
        };
        Ok(SV2_SRI_OK)
    })())
}

/////////////////////////////////
// Mining protocol: jobs and shares
/////////////////////////////////

/// NewMiningJob (0x15).  `has_min_ntime` false is a future job.
#[repr(C)]
pub struct Sv2SriNewMiningJob {
    pub channel_id: u32,
    pub job_id: u32,
    pub has_min_ntime: bool,
    pub min_ntime: u32,
    pub version: u32,
    pub merkle_root: [u8; 32],
}

/// NewExtendedMiningJob (0x1f).  `merkle_path` is `merkle_path_count`
/// 32 byte hashes back to back.
#[repr(C)]
pub struct Sv2SriNewExtendedMiningJob {
    pub channel_id: u32,
    pub job_id: u32,
    pub has_min_ntime: bool,
    pub min_ntime: u32,
    pub version: u32,
    pub version_rolling_allowed: bool,
    pub merkle_path_count: u8,
    pub merkle_path: Sv2SriBytes,
    pub coinbase_tx_prefix: Sv2SriBytes,
    pub coinbase_tx_suffix: Sv2SriBytes,
}

/// SetNewPrevHash (0x20)
#[repr(C)]
pub struct Sv2SriSetNewPrevHash {
    pub channel_id: u32,
    pub job_id: u32,
    pub prev_hash: [u8; 32],
    pub min_ntime: u32,
    pub nbits: u32,
}

/// SubmitSharesStandard (0x1a)
#[repr(C)]
pub struct Sv2SriSubmitSharesStandard {
    pub channel_id: u32,
    pub sequence_number: u32,
    pub job_id: u32,
    pub nonce: u32,
    pub ntime: u32,
    pub version: u32,
}

/// SubmitSharesExtended (0x1b)
#[repr(C)]
pub struct Sv2SriSubmitSharesExtended {
    pub channel_id: u32,
    pub sequence_number: u32,
    pub job_id: u32,
    pub nonce: u32,
    pub ntime: u32,
    pub version: u32,
    pub extranonce: Sv2SriBytes,
}

/// SubmitShares.Success (0x1c)
#[repr(C)]
pub struct Sv2SriSubmitSharesSuccess {
    pub channel_id: u32,
    pub last_sequence_number: u32,
    pub new_submits_accepted_count: u32,
    pub new_shares_sum: u64,
}

/// SubmitShares.Error (0x1d)
#[repr(C)]
pub struct Sv2SriSubmitSharesError {
    pub channel_id: u32,
    pub sequence_number: u32,
    pub error_code: Sv2SriBytes,
}

fn opt_ntime(has: bool, v: u32) -> Sv2Option<'static, u32> {
    Sv2Option::new(if has { Some(v) } else { None })
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_new_mining_job_encode(m: *const Sv2SriNewMiningJob, out: *mut u8, cap: u32) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        let msg = NewMiningJob {
            channel_id: m.channel_id,
            job_id: m.job_id,
            ntime_start: opt_ntime(m.has_min_ntime, m.min_ntime),
            version: m.version,
            merkle_root: u256(&m.merkle_root)?,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_NEW_MINING_JOB,
            mining_sv2::CHANNEL_BIT_NEW_MINING_JOB,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_new_mining_job_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriNewMiningJob,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<NewMiningJob>(payload, len)?, obj_mut(out)?) };
        let ntime = msg.ntime_start.clone().into_inner();
        out.channel_id = msg.channel_id;
        out.job_id = msg.job_id;
        out.has_min_ntime = ntime.is_some();
        out.min_ntime = ntime.unwrap_or(0);
        out.version = msg.version;
        copy32(&mut out.merkle_root, &msg.merkle_root);
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_new_extended_mining_job_encode(
    m: *const Sv2SriNewExtendedMiningJob,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte views come from the caller's struct
        let (path, prefix, suffix) = unsafe {
            (
                m.merkle_path.as_slice()?,
                b064k(&m.coinbase_tx_prefix)?,
                b064k(&m.coinbase_tx_suffix)?,
            )
        };
        if path.len() != m.merkle_path_count as usize * 32 {
            return Err(SV2_SRI_ERR_INVALID);
        }
        let mut hashes = Vec::with_capacity(m.merkle_path_count as usize);
        for h in path.chunks_exact(32) {
            hashes.push(U256::try_from(h).map_err(|_| SV2_SRI_ERR_INVALID)?);
        }
        let msg = NewExtendedMiningJob {
            channel_id: m.channel_id,
            job_id: m.job_id,
            ntime_start: opt_ntime(m.has_min_ntime, m.min_ntime),
            version: m.version,
            version_rolling_allowed: m.version_rolling_allowed,
            merkle_path: Seq0255::new(hashes).map_err(|_| SV2_SRI_ERR_INVALID)?,
            coinbase_tx_prefix: prefix,
            coinbase_tx_suffix: suffix,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB,
            mining_sv2::CHANNEL_BIT_NEW_EXTENDED_MINING_JOB,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_new_extended_mining_job_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriNewExtendedMiningJob,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<NewExtendedMiningJob>(payload, len)?, obj_mut(out)?) };
        // The hashes sit back to back in the payload after their u8 count;
        // binary_sv2 hands them out one by one, so check they are contiguous
        // before describing them as one range.
        let path = msg.merkle_path.as_slice();
        let merkle_path = match path.first() {
            None => Sv2SriBytes::EMPTY,
            Some(first) => {
                let base = first.as_bytes().as_ptr();
                for (i, h) in path.iter().enumerate() {
                    if h.as_bytes().as_ptr() != base.wrapping_add(i * 32) {
                        return Err(SV2_SRI_ERR_INVALID);
                    }
                }
                Sv2SriBytes {
                    data: base,
                    len: (path.len() * 32) as u32,
                }
            }
        };
        let ntime = msg.ntime_start.clone().into_inner();
        *out = Sv2SriNewExtendedMiningJob {
            channel_id: msg.channel_id,
            job_id: msg.job_id,
            has_min_ntime: ntime.is_some(),
            min_ntime: ntime.unwrap_or(0),
            version: msg.version,
            version_rolling_allowed: msg.version_rolling_allowed,
            merkle_path_count: path.len() as u8,
            merkle_path,
            coinbase_tx_prefix: view(msg.coinbase_tx_prefix.as_bytes()),
            coinbase_tx_suffix: view(msg.coinbase_tx_suffix.as_bytes()),
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_set_new_prev_hash_encode(
    m: *const Sv2SriSetNewPrevHash,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        let msg = SetNewPrevHash {
            channel_id: m.channel_id,
            job_id: m.job_id,
            prev_hash: u256(&m.prev_hash)?,
            ntime_start: m.min_ntime,
            nbits: m.nbits,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH,
            mining_sv2::CHANNEL_BIT_MINING_SET_NEW_PREV_HASH,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_set_new_prev_hash_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSetNewPrevHash,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SetNewPrevHash>(payload, len)?, obj_mut(out)?) };
        out.channel_id = msg.channel_id;
        out.job_id = msg.job_id;
        copy32(&mut out.prev_hash, &msg.prev_hash);
        out.min_ntime = msg.ntime_start;
        out.nbits = msg.nbits;
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_submit_shares_standard_encode(
    m: *const Sv2SriSubmitSharesStandard,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        let msg = SubmitSharesStandard {
            channel_id: m.channel_id,
            sequence_number: m.sequence_number,
            job_id: m.job_id,
            nonce: m.nonce,
            ntime: m.ntime,
            version: m.version,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_STANDARD,
            mining_sv2::CHANNEL_BIT_SUBMIT_SHARES_STANDARD,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_submit_shares_standard_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSubmitSharesStandard,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SubmitSharesStandard>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriSubmitSharesStandard {
            channel_id: msg.channel_id,
            sequence_number: msg.sequence_number,
            job_id: msg.job_id,
            nonce: msg.nonce,
            ntime: msg.ntime,
            version: msg.version,
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_submit_shares_extended_encode(
    m: *const Sv2SriSubmitSharesExtended,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = SubmitSharesExtended {
            channel_id: m.channel_id,
            sequence_number: m.sequence_number,
            job_id: m.job_id,
            nonce: m.nonce,
            ntime: m.ntime,
            version: m.version,
            extranonce: unsafe { b032(&m.extranonce)? },
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED,
            mining_sv2::CHANNEL_BIT_SUBMIT_SHARES_EXTENDED,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_submit_shares_extended_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSubmitSharesExtended,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SubmitSharesExtended>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriSubmitSharesExtended {
            channel_id: msg.channel_id,
            sequence_number: msg.sequence_number,
            job_id: msg.job_id,
            nonce: msg.nonce,
            ntime: msg.ntime,
            version: msg.version,
            extranonce: view(msg.extranonce.as_bytes()),
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_submit_shares_success_encode(
    m: *const Sv2SriSubmitSharesSuccess,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        let msg = SubmitSharesSuccess {
            channel_id: m.channel_id,
            last_sequence_number: m.last_sequence_number,
            new_submits_accepted_count: m.new_submits_accepted_count,
            new_shares_sum: m.new_shares_sum,
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS,
            mining_sv2::CHANNEL_BIT_SUBMIT_SHARES_SUCCESS,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_submit_shares_success_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSubmitSharesSuccess,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SubmitSharesSuccess>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriSubmitSharesSuccess {
            channel_id: msg.channel_id,
            last_sequence_number: msg.last_sequence_number,
            new_submits_accepted_count: msg.new_submits_accepted_count,
            new_shares_sum: msg.new_shares_sum,
        };
        Ok(SV2_SRI_OK)
    })())
}

/// # Safety
/// Encoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_submit_shares_error_encode(
    m: *const Sv2SriSubmitSharesError,
    out: *mut u8,
    cap: u32,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let m = unsafe { obj(m)? };
        // SAFETY: the byte view comes from the caller's struct
        let msg = SubmitSharesError {
            channel_id: m.channel_id,
            sequence_number: m.sequence_number,
            error_code: unsafe { str0255(&m.error_code)? },
        };
        encode(
            msg,
            mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_ERROR,
            mining_sv2::CHANNEL_BIT_SUBMIT_SHARES_ERROR,
            out,
            cap,
        )
    })())
}

/// # Safety
/// Decoder contract: see "Messages" at the top of sv2_sri.h.
#[no_mangle]
pub unsafe extern "C" fn sv2_sri_submit_shares_error_decode(
    payload: *mut u8,
    len: u32,
    out: *mut Sv2SriSubmitSharesError,
) -> i32 {
    ret((|| {
        // SAFETY: forwarded to the caller
        let (msg, out) = unsafe { (decode::<SubmitSharesError>(payload, len)?, obj_mut(out)?) };
        *out = Sv2SriSubmitSharesError {
            channel_id: msg.channel_id,
            sequence_number: msg.sequence_number,
            error_code: view(msg.error_code.as_bytes()),
        };
        Ok(SV2_SRI_OK)
    })())
}
