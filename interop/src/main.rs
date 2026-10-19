// sri_peer: drive the Stratum V2 reference crates (SRI) against sv2.cc.
//
//   sri_peer initiator <host:port> <authority_hex|none> [standard]
//   sri_peer responder <port>
//
// Blocking sockets and unwraps everywhere: this is a test fixture, not a
// role.  Anything unexpected is a failure and should panic loudly.

use std::convert::TryInto;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use binary_sv2::{from_bytes, GetSize, Serialize, Seq0255, Sv2Option, B032, B064K, U256};
use codec_sv2::{
    Decrypted, Handshake, MessageFrame, NoiseDecoder, NoiseEncoder, SerializedFrame,
    TransportDecryptState, TransportEncryptState,
};
use common_messages_sv2::{Protocol, SetupConnection, SetupConnectionSuccess};
use mining_sv2::*;
use noise_sv2::{Initiator, Responder, ELLSWIFT_ENCODING_SIZE, INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE};
use secp256k1::hashes::{sha256d, Hash};

const MSG_SETUP_CONNECTION: u8 = 0x00;
const MSG_SETUP_CONNECTION_SUCCESS: u8 = 0x01;
const MSG_OPEN_STANDARD_MINING_CHANNEL: u8 = 0x10;
const MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS: u8 = 0x11;
const MSG_OPEN_EXTENDED_MINING_CHANNEL: u8 = 0x13;
const MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS: u8 = 0x14;
const MSG_NEW_MINING_JOB: u8 = 0x15;
const MSG_SUBMIT_SHARES_STANDARD: u8 = 0x1a;
const MSG_SUBMIT_SHARES_EXTENDED: u8 = 0x1b;
const MSG_SUBMIT_SHARES_SUCCESS: u8 = 0x1c;
const MSG_SUBMIT_SHARES_ERROR: u8 = 0x1d;
const MSG_NEW_EXTENDED_MINING_JOB: u8 = 0x1f;
const MSG_SET_NEW_PREV_HASH: u8 = 0x20;
const MSG_SET_TARGET: u8 = 0x21;

struct Link {
    stream: TcpStream,
    encoder: NoiseEncoder,
    decoder: NoiseDecoder,
    enc: TransportEncryptState,
    dec: Option<TransportDecryptState>,
}

impl Link {
    fn send<T: Serialize + GetSize>(&mut self, msg: T, msg_type: u8, channel_msg: bool) {
        let frame: MessageFrame<T> =
            MessageFrame::from_message(msg, msg_type, 0, channel_msg).expect("frame");
        let bytes = self
            .encoder
            .encode_transport(frame, &mut self.enc)
            .expect("encode");
        self.stream.write_all(&bytes[..]).expect("write");
    }

    fn recv(&mut self) -> SerializedFrame {
        let mut state = self.dec.take().expect("decrypt state");
        loop {
            let buf = self.decoder.writable();
            self.stream.read_exact(buf).expect("read frame bytes");
            match self.decoder.next_transport_frame(state) {
                Ok(Decrypted::Frame(frame, s)) => {
                    self.dec = Some(s);
                    return frame;
                }
                Ok(Decrypted::Incomplete(_, s)) => state = s,
                Err(e) => panic!("decode failed: {e:?}"),
            }
        }
    }
}

fn hex_to_32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    assert_eq!(s.len(), 64, "expected 64 hex chars");
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex");
    }
    out
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32
}

fn merkle_root(coinbase: &[u8], path: &[[u8; 32]]) -> [u8; 32] {
    let mut h = sha256d::Hash::hash(coinbase).to_byte_array();
    for p in path {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&h);
        pair[32..].copy_from_slice(p);
        h = sha256d::Hash::hash(&pair).to_byte_array();
    }
    h
}

fn header_hash(version: u32, prev: &[u8; 32], root: &[u8; 32], ntime: u32, nbits: u32, nonce: u32) -> [u8; 32] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&version.to_le_bytes());
    h[4..36].copy_from_slice(prev);
    h[36..68].copy_from_slice(root);
    h[68..72].copy_from_slice(&ntime.to_le_bytes());
    h[72..76].copy_from_slice(&nbits.to_le_bytes());
    h[76..80].copy_from_slice(&nonce.to_le_bytes());
    sha256d::Hash::hash(&h).to_byte_array()
}

fn meets_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if hash[i] < target[i] {
            return true;
        }
        if hash[i] > target[i] {
            return false;
        }
    }
    true
}

fn target_from_shift(shift: u32) -> [u8; 32] {
    let mut t = [0u8; 32];
    for i in 0..(256 - shift) as usize {
        t[i / 8] |= 1 << (i % 8);
    }
    t
}

/////////////////////////////////
// SRI initiator against sv2_pool_sim
/////////////////////////////////

fn run_initiator(addr: &str, authority: &str, standard: bool) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    let initiator = if authority == "none" {
        Initiator::without_pk().expect("initiator")
    } else {
        Initiator::from_raw_k(hex_to_32(authority)).expect("initiator")
    };
    let hs = Handshake::initiator(initiator);
    let (act1, hs) = hs.step_0().expect("step_0");
    stream.write_all(act1.payload()).expect("write act1");
    let mut act2 = [0u8; INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE];
    stream.read_exact(&mut act2).expect("read act2");
    let transport = hs.step_2(act2).expect("step_2: handshake or certificate rejected");
    let (enc, dec) = transport.split();
    println!("handshake complete (authenticated={})", authority != "none");

    let mut link = Link {
        stream,
        encoder: NoiseEncoder::new(),
        decoder: NoiseDecoder::new(),
        enc,
        dec: Some(dec),
    };

    let setup = SetupConnection {
        protocol: Protocol::MiningProtocol,
        min_version: 2,
        max_version: 2,
        flags: 0b100, // REQUIRES_VERSION_ROLLING
        endpoint_host: "127.0.0.1".try_into().unwrap(),
        endpoint_port: 0,
        vendor: "SRI".try_into().unwrap(),
        hardware_version: "sri_peer".try_into().unwrap(),
        firmware: "stratum crates".try_into().unwrap(),
        device_id: "".try_into().unwrap(),
    };
    link.send(setup, MSG_SETUP_CONNECTION, false);
    let mut f = link.recv();
    assert_eq!(f.header().msg_type(), MSG_SETUP_CONNECTION_SUCCESS, "SetupConnection rejected");
    assert!(!f.header().channel_msg());
    let ok: SetupConnectionSuccess = from_bytes(f.payload()).expect("SetupConnectionSuccess");
    println!("SetupConnectionSuccess version={} flags={:#x}", ok.used_version, ok.flags);
    assert_eq!(ok.used_version, 2);

    let max_target = [0xffu8; 32];
    let (channel_id, mut target, extranonce_prefix, extranonce_size) = if standard {
        let open = OpenStandardMiningChannel {
            request_id: 1,
            user_identity: "bc1qsri.worker".try_into().unwrap(),
            nominal_hash_rate: 1.0e6,
            max_target: U256::new(&max_target).unwrap(),
        };
        link.send(open, MSG_OPEN_STANDARD_MINING_CHANNEL, false);
        let mut f = link.recv();
        assert_eq!(f.header().msg_type(), MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, "channel rejected");
        let ok: OpenStandardMiningChannelSuccess = from_bytes(f.payload()).expect("OpenStandardMiningChannelSuccess");
        println!("OpenStandardMiningChannelSuccess channel={}", ok.channel_id);
        let t: [u8; 32] = ok.target.as_bytes().try_into().unwrap();
        (ok.channel_id, t, ok.extranonce_prefix.as_bytes().to_vec(), 0u16)
    } else {
        let open = OpenExtendedMiningChannel {
            request_id: 1,
            user_identity: "bc1qsri.worker".try_into().unwrap(),
            nominal_hash_rate: 1.0e6,
            max_target: U256::new(&max_target).unwrap(),
            min_extranonce_size: 8,
        };
        link.send(open, MSG_OPEN_EXTENDED_MINING_CHANNEL, false);
        let mut f = link.recv();
        assert_eq!(f.header().msg_type(), MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, "channel rejected");
        let ok: OpenExtendedMiningChannelSuccess = from_bytes(f.payload()).expect("OpenExtendedMiningChannelSuccess");
        println!(
            "OpenExtendedMiningChannelSuccess channel={} extranonce_size={} prefix={}",
            ok.channel_id,
            ok.extranonce_size,
            to_hex(ok.extranonce_prefix.as_bytes())
        );
        assert!(ok.extranonce_size >= 8);
        assert!(ok.extranonce_prefix.len() + ok.extranonce_size as usize <= 32);
        let t: [u8; 32] = ok.target.as_bytes().try_into().unwrap();
        (ok.channel_id, t, ok.extranonce_prefix.as_bytes().to_vec(), ok.extranonce_size)
    };

    // job state
    let mut job_id = None;
    let mut version = 0u32;
    let mut rolling = false;
    let mut prefix = Vec::new();
    let mut suffix = Vec::new();
    let mut path: Vec<[u8; 32]> = Vec::new();
    let mut merkle_root_std = [0u8; 32];
    let mut prev = None;
    let mut min_ntime = 0u32;
    let mut nbits = 0u32;

    while prev.is_none() || job_id.is_none() {
        let mut f = link.recv();
        let h = f.header();
        assert!(h.channel_msg(), "job messages must carry the channel bit");
        match h.msg_type() {
            MSG_NEW_EXTENDED_MINING_JOB => {
                let j: NewExtendedMiningJob = from_bytes(f.payload()).expect("NewExtendedMiningJob");
                assert_eq!(j.channel_id, channel_id);
                assert!(!standard);
                println!(
                    "NewExtendedMiningJob id={} future={} path={} prefix={} suffix={}",
                    j.job_id,
                    j.ntime_start.as_ref().is_none(),
                    j.merkle_path.clone().into_inner().len(),
                    j.coinbase_tx_prefix.len(),
                    j.coinbase_tx_suffix.len()
                );
                job_id = Some(j.job_id);
                version = j.version;
                rolling = j.version_rolling_allowed;
                prefix = j.coinbase_tx_prefix.as_bytes().to_vec();
                suffix = j.coinbase_tx_suffix.as_bytes().to_vec();
                path = j
                    .merkle_path
                    .into_inner()
                    .iter()
                    .map(|p| p.as_bytes().try_into().unwrap())
                    .collect();
            }
            MSG_NEW_MINING_JOB => {
                let j: NewMiningJob = from_bytes(f.payload()).expect("NewMiningJob");
                assert_eq!(j.channel_id, channel_id);
                assert!(standard);
                println!("NewMiningJob id={} future={}", j.job_id, j.ntime_start.as_ref().is_none());
                job_id = Some(j.job_id);
                version = j.version;
                merkle_root_std = j.merkle_root.as_bytes().try_into().unwrap();
            }
            MSG_SET_NEW_PREV_HASH => {
                let p: SetNewPrevHash = from_bytes(f.payload()).expect("SetNewPrevHash");
                assert_eq!(p.channel_id, channel_id);
                assert_eq!(Some(p.job_id), job_id, "SetNewPrevHash must reference the future job");
                let ph: [u8; 32] = p.prev_hash.as_bytes().try_into().unwrap();
                prev = Some(ph);
                min_ntime = p.ntime_start;
                nbits = p.nbits;
                println!("SetNewPrevHash job={} nbits={:#x}", p.job_id, p.nbits);
            }
            MSG_SET_TARGET => {
                let t: SetTarget = from_bytes(f.payload()).expect("SetTarget");
                target = t.target.as_bytes().try_into().unwrap();
            }
            other => panic!("unexpected message {other:#x}"),
        }
    }

    // mine one share
    let prev = prev.unwrap();
    let job_id = job_id.unwrap();
    let extranonce: Vec<u8> = (0..extranonce_size).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
    let root = if standard {
        merkle_root_std
    } else {
        let mut cb = prefix.clone();
        cb.extend_from_slice(&extranonce_prefix);
        cb.extend_from_slice(&extranonce);
        cb.extend_from_slice(&suffix);
        merkle_root(&cb, &path)
    };
    let version = if rolling { version | 0x0000_4000 } else { version };
    let mut nonce = 0u32;
    let mut tries = 0u64;
    loop {
        tries += 1;
        let h = header_hash(version, &prev, &root, min_ntime, nbits, nonce);
        if meets_target(&h, &target) {
            println!("found share after {tries} hashes: {}", to_hex(&h));
            break;
        }
        nonce = nonce.wrapping_add(1);
    }

    if standard {
        let s = SubmitSharesStandard {
            channel_id,
            sequence_number: 0,
            job_id,
            nonce,
            ntime: min_ntime,
            version,
        };
        link.send(s, MSG_SUBMIT_SHARES_STANDARD, true);
    } else {
        let s = SubmitSharesExtended {
            channel_id,
            sequence_number: 0,
            job_id,
            nonce,
            ntime: min_ntime,
            version,
            extranonce: B032::new(&extranonce).unwrap(),
        };
        link.send(s, MSG_SUBMIT_SHARES_EXTENDED, true);
    }

    let mut f = link.recv();
    match f.header().msg_type() {
        MSG_SUBMIT_SHARES_SUCCESS => {
            let s: SubmitSharesSuccess = from_bytes(f.payload()).expect("SubmitSharesSuccess");
            assert_eq!(s.channel_id, channel_id);
            assert_eq!(s.last_sequence_number, 0);
            assert_eq!(s.new_submits_accepted_count, 1);
            println!("SubmitSharesSuccess sum={}", s.new_shares_sum);
        }
        MSG_SUBMIT_SHARES_ERROR => {
            let e: SubmitSharesError = from_bytes(f.payload()).expect("SubmitSharesError");
            panic!("share rejected: {}", e.error_code.as_utf8_or_hex());
        }
        other => panic!("unexpected reply {other:#x}"),
    }
    println!("INTEROP OK (sri initiator)");
}

/////////////////////////////////
// SRI responder against sv2_miner_sim
/////////////////////////////////

fn run_responder(port: u16) {
    use secp256k1::{Keypair, Secp256k1};
    let secp = Secp256k1::new();
    let (mut sk, pk) = secp.generate_keypair(&mut rand::thread_rng());
    if pk.x_only_public_key().1 == secp256k1::Parity::Odd {
        sk = sk.negate();
    }
    let kp = Keypair::from_secret_key(&secp, &sk);
    let authority_pk = kp.x_only_public_key().0.serialize();
    println!("authority_hex: {}", to_hex(&authority_pk));

    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    println!("listening on 127.0.0.1:{port}");
    let (mut stream, _) = listener.accept().expect("accept");

    let responder = Responder::from_authority_kp(&authority_pk, &sk.secret_bytes(), std::time::Duration::from_secs(3600)).expect("responder");
    let hs = Handshake::responder(responder);
    let mut act1 = [0u8; ELLSWIFT_ENCODING_SIZE];
    stream.read_exact(&mut act1).expect("read act1");
    let (act2, transport) = hs.step_1(act1).expect("step_1");
    stream.write_all(act2.payload()).expect("write act2");
    let (enc, dec) = transport.split();
    println!("handshake complete");

    let mut link = Link {
        stream,
        encoder: NoiseEncoder::new(),
        decoder: NoiseDecoder::new(),
        enc,
        dec: Some(dec),
    };

    let mut f = link.recv();
    assert_eq!(f.header().msg_type(), MSG_SETUP_CONNECTION);
    let sc: SetupConnection = from_bytes(f.payload()).expect("SetupConnection");
    println!(
        "SetupConnection flags={:#x} vendor={} firmware={}",
        sc.flags,
        sc.vendor.as_utf8_or_hex(),
        sc.firmware.as_utf8_or_hex()
    );
    assert!(sc.min_version <= 2 && sc.max_version >= 2);
    link.send(SetupConnectionSuccess { used_version: 2, flags: 0 }, MSG_SETUP_CONNECTION_SUCCESS, false);

    let target = target_from_shift(12);
    let extranonce_prefix = [0xa1u8, 0xb2, 0xc3, 0xd4];
    let extranonce_size = 8u16;
    let prefix: Vec<u8> = (0..60u8).collect();
    let suffix: Vec<u8> = (0..90u8).map(|x| x ^ 0x5a).collect();
    let path: Vec<[u8; 32]> = (0..3u8).map(|i| [i + 1; 32]).collect();
    let prev = [0x99u8; 32];
    let min_ntime = now();
    let nbits = 0x1d00ffffu32;
    let version = 0x2000_0000u32;
    let channel_id = 7u32;

    let mut f = link.recv();
    let standard = match f.header().msg_type() {
        MSG_OPEN_EXTENDED_MINING_CHANNEL => {
            let o: OpenExtendedMiningChannel = from_bytes(f.payload()).expect("OpenExtendedMiningChannel");
            println!("OpenExtendedMiningChannel user={} min_extranonce={}", o.user_identity.as_utf8_or_hex(), o.min_extranonce_size);
            assert!(o.min_extranonce_size <= extranonce_size);
            let ok = OpenExtendedMiningChannelSuccess {
                request_id: o.request_id,
                channel_id,
                target: U256::new(&target).unwrap(),
                extranonce_size,
                extranonce_prefix: B032::new(&extranonce_prefix).unwrap(),
                group_channel_id: 0,
            };
            link.send(ok, MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, false);
            false
        }
        MSG_OPEN_STANDARD_MINING_CHANNEL => {
            let o: OpenStandardMiningChannel = from_bytes(f.payload()).expect("OpenStandardMiningChannel");
            println!("OpenStandardMiningChannel user={}", o.user_identity.as_utf8_or_hex());
            let ok = OpenStandardMiningChannelSuccess {
                request_id: o.request_id,
                channel_id,
                target: U256::new(&target).unwrap(),
                extranonce_prefix: B032::new(&extranonce_prefix).unwrap(),
                group_channel_id: 0,
            };
            link.send(ok, MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, false);
            true
        }
        other => panic!("unexpected message {other:#x}"),
    };

    let job_id = 100u32;
    let std_root = {
        let mut cb = prefix.clone();
        cb.extend_from_slice(&extranonce_prefix);
        cb.extend_from_slice(&suffix);
        merkle_root(&cb, &path)
    };
    if standard {
        let j = NewMiningJob {
            channel_id,
            job_id,
            ntime_start: Sv2Option::new(None),
            version,
            merkle_root: U256::new(&std_root).unwrap(),
        };
        link.send(j, MSG_NEW_MINING_JOB, true);
    } else {
        let path_items: Vec<U256> = path.iter().map(|p| U256::new(p).unwrap()).collect();
        let j = NewExtendedMiningJob {
            channel_id,
            job_id,
            ntime_start: Sv2Option::new(None),
            version,
            version_rolling_allowed: true,
            merkle_path: Seq0255::new(path_items).unwrap(),
            coinbase_tx_prefix: B064K::new(&prefix).unwrap(),
            coinbase_tx_suffix: B064K::new(&suffix).unwrap(),
        };
        link.send(j, MSG_NEW_EXTENDED_MINING_JOB, true);
    }
    let p = SetNewPrevHash {
        channel_id,
        job_id,
        prev_hash: U256::new(&prev).unwrap(),
        ntime_start: min_ntime,
        nbits,
    };
    link.send(p, MSG_SET_NEW_PREV_HASH, true);
    println!("sent job {job_id}");

    let mut f = link.recv();
    assert!(f.header().channel_msg());
    let (seq, sjob, nonce, ntime, sversion, extranonce) = match f.header().msg_type() {
        MSG_SUBMIT_SHARES_EXTENDED => {
            let s: SubmitSharesExtended = from_bytes(f.payload()).expect("SubmitSharesExtended");
            (s.sequence_number, s.job_id, s.nonce, s.ntime, s.version, s.extranonce.as_bytes().to_vec())
        }
        MSG_SUBMIT_SHARES_STANDARD => {
            let s: SubmitSharesStandard = from_bytes(f.payload()).expect("SubmitSharesStandard");
            (s.sequence_number, s.job_id, s.nonce, s.ntime, s.version, Vec::new())
        }
        other => panic!("unexpected message {other:#x}"),
    };
    assert_eq!(sjob, job_id);
    assert!(ntime >= min_ntime);
    assert_eq!(sversion & !0x1fff_e000, version & !0x1fff_e000, "non-rollable version bits changed");
    let root = if standard {
        std_root
    } else {
        assert_eq!(extranonce.len(), extranonce_size as usize);
        let mut cb = prefix.clone();
        cb.extend_from_slice(&extranonce_prefix);
        cb.extend_from_slice(&extranonce);
        cb.extend_from_slice(&suffix);
        merkle_root(&cb, &path)
    };
    let h = header_hash(sversion, &prev, &root, ntime, nbits, nonce);
    println!("share hash {}", to_hex(&h));
    if meets_target(&h, &target) {
        let s = SubmitSharesSuccess {
            channel_id,
            last_sequence_number: seq,
            new_submits_accepted_count: 1,
            new_shares_sum: 1,
        };
        link.send(s, MSG_SUBMIT_SHARES_SUCCESS, true);
        println!("accepted share");
        println!("INTEROP OK (sri responder)");
    } else {
        let e = SubmitSharesError {
            channel_id,
            sequence_number: seq,
            error_code: "difficulty-too-low".try_into().unwrap(),
        };
        link.send(e, MSG_SUBMIT_SHARES_ERROR, true);
        panic!("share from sv2_miner_sim does not meet the target");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("initiator") => {
            let addr = args.get(2).expect("host:port");
            let authority = args.get(3).map(|s| s.as_str()).unwrap_or("none");
            let standard = args.get(4).map(|s| s == "standard").unwrap_or(false);
            run_initiator(addr, authority, standard);
        }
        Some("responder") => {
            let port: u16 = args.get(2).expect("port").parse().expect("port");
            run_responder(port);
        }
        _ => {
            eprintln!("usage: sri_peer initiator <host:port> <authority_hex|none> [standard]\n       sri_peer responder <port>");
            std::process::exit(2);
        }
    }
}
