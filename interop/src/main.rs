// sri_peer: drive the Stratum V2 reference crates (SRI) against sv2.cc.
//
//   sri_peer initiator <host:port> <authority|none> [standard]
//   sri_peer responder <port>
//   sri_peer conformance <host:port> <authority>
//
// The authority key is 64 hex characters or the base58check form that
// sv2.cc's DATUM Gateway prints and SRI's roles take in their configs.
//
// Blocking sockets and unwraps everywhere: this is a test fixture, not a
// role.  Anything unexpected is a failure and should panic loudly.

use std::convert::TryInto;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};

use binary_sv2::{from_bytes, GetSize, Serialize, Seq0255, Sv2Option, B032, B064K, U256};
use codec_sv2::{
    Decrypted, Handshake, MessageFrame, NoiseDecoder, NoiseEncoder, SerializedFrame,
    TransportDecryptState, TransportEncryptState,
};
use common_messages_sv2::{Protocol, SetupConnection, SetupConnectionSuccess};
use mining_sv2::*;
use noise_sv2::{Initiator, Responder, ELLSWIFT_ENCODING_SIZE, INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE};
use secp256k1::hashes::{sha256d, Hash};
use sha2::digest::generic_array::GenericArray;

mod conformance;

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

// General purpose version bits a miner may roll (BIP 320)
const VERSION_ROLLING_MASK: u32 = 0x1fff_e000;

struct Link {
    stream: TcpStream,
    encoder: NoiseEncoder,
    enc: TransportEncryptState,
    // None once split_reader has moved it to its own thread
    reader: Option<Reader>,
}

struct Reader {
    stream: TcpStream,
    decoder: NoiseDecoder,
    dec: Option<TransportDecryptState>,
}

impl Link {
    fn new(stream: TcpStream, enc: TransportEncryptState, dec: TransportDecryptState) -> Self {
        let reader = Reader {
            stream: stream.try_clone().expect("clone stream"),
            decoder: NoiseDecoder::new(),
            dec: Some(dec),
        };
        Link {
            stream,
            encoder: NoiseEncoder::new(),
            enc,
            reader: Some(reader),
        }
    }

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
        self.reader.as_mut().expect("reader runs on its own thread").recv().expect("read frame bytes")
    }

    // Move the receiving side to a thread that forwards every frame as
    // (msg_type, channel bit, payload); the Link keeps sending.
    fn split_reader(&mut self) -> mpsc::Receiver<(u8, bool, Vec<u8>)> {
        let (tx, rx) = mpsc::channel();
        let mut reader = self.reader.take().expect("reader already split");
        std::thread::spawn(move || {
            while let Some(mut f) = reader.recv() {
                let h = f.header();
                if tx.send((h.msg_type(), h.channel_msg(), f.payload().to_vec())).is_err() {
                    break;
                }
            }
        });
        rx
    }
}

impl Reader {
    // None once the connection is gone
    fn recv(&mut self) -> Option<SerializedFrame> {
        let mut state = self.dec.take().expect("decrypt state");
        loop {
            let buf = self.decoder.read_buf();
            let n = buf.len();
            self.stream.read_exact(buf).ok()?;
            self.decoder.advance(n).expect("advance");
            match self.decoder.next_transport_frame(state) {
                Ok(Decrypted::Frame(frame, s)) => {
                    self.dec = Some(s);
                    return Some(frame);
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

// 64 hex characters, or base58check over a 2-byte version and the key
fn parse_authority(s: &str) -> [u8; 32] {
    if s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return hex_to_32(s);
    }
    let raw = bs58::decode(s).with_check(None).into_vec().expect("authority key: neither hex nor base58check");
    assert_eq!(raw.len(), 34, "authority key: expected a 2-byte version and 32 key bytes");
    assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), 1, "authority key: unknown version");
    raw[2..].try_into().unwrap()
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
// Share search
/////////////////////////////////

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    sha2::compress256(state, std::slice::from_ref(GenericArray::from_slice(block)));
}

fn words_to_bytes(words: &[u32; 8], out: &mut [u8]) {
    for (i, w) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
}

// Every nonce under one header, two compressions each: the first 64 header
// bytes do not change with the nonce, so their midstate is computed once.
fn scan_nonces(version: u32, prev: &[u8; 32], root: &[u8; 32], ntime: u32, nbits: u32, target: &[u8; 32], stop: &AtomicBool) -> Option<(u32, [u8; 32])> {
    let mut first = [0u8; 64];
    first[0..4].copy_from_slice(&version.to_le_bytes());
    first[4..36].copy_from_slice(prev);
    first[36..64].copy_from_slice(&root[..28]);
    let mut mid = SHA256_H0;
    compress(&mut mid, &first);

    let mut tail = [0u8; 64];
    tail[0..4].copy_from_slice(&root[28..]);
    tail[4..8].copy_from_slice(&ntime.to_le_bytes());
    tail[8..12].copy_from_slice(&nbits.to_le_bytes());
    tail[16] = 0x80;
    tail[56..].copy_from_slice(&640u64.to_be_bytes());
    let mut second = [0u8; 64];
    second[32] = 0x80;
    second[56..].copy_from_slice(&256u64.to_be_bytes());
    // the last state word is the hash's top 32 bits; when the target has
    // them zero, anything else cannot qualify
    let top_zero = target[28..] == [0u8; 4];

    let mut nonce = 0u32;
    loop {
        if nonce & 0xfffff == 0 && stop.load(Ordering::Relaxed) {
            return None;
        }
        tail[12..16].copy_from_slice(&nonce.to_le_bytes());
        let mut s = mid;
        compress(&mut s, &tail);
        words_to_bytes(&s, &mut second[..32]);
        let mut d = SHA256_H0;
        compress(&mut d, &second);
        if d[7] == 0 || !top_zero {
            let mut h = [0u8; 32];
            words_to_bytes(&d, &mut h);
            if meets_target(&h, target) {
                return Some((nonce, h));
            }
        }
        if nonce == u32::MAX {
            return None;
        }
        nonce += 1;
    }
}

// Search on every core.  Each thread takes its own slice of the rolled field
// (the version bits when the job allows rolling, ntime otherwise) and the
// whole nonce range under each value.  Meanwhile the calling thread runs
// watch(), which waits briefly for the pool and returns true when the work
// has gone stale.  Returns (version, ntime, nonce), or None if abandoned.
fn mine(version: u32, rolling: bool, prev: &[u8; 32], root: &[u8; 32], ntime: u32, nbits: u32, target: &[u8; 32], mut watch: impl FnMut() -> bool) -> Option<(u32, u32, u32)> {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as u32;
    let stop = AtomicBool::new(false);
    let abandoned = AtomicBool::new(false);
    let watch_panic = Mutex::new(None);
    let found = Mutex::new(None);
    let start = std::time::Instant::now();
    std::thread::scope(|s| {
        for t in 0..threads {
            let (stop, found) = (&stop, &found);
            s.spawn(move || {
                let mut k = t;
                while !stop.load(Ordering::Relaxed) {
                    let (v, nt) = if rolling {
                        assert!(k < 0xffff, "version rolling space exhausted");
                        ((version & !VERSION_ROLLING_MASK) | (((k + 1) << 13) & VERSION_ROLLING_MASK), ntime)
                    } else {
                        (version, ntime + k)
                    };
                    if let Some((nonce, h)) = scan_nonces(v, prev, root, nt, nbits, target, stop) {
                        stop.store(true, Ordering::Relaxed);
                        found.lock().unwrap().get_or_insert((v, nt, nonce, h));
                    }
                    k += threads;
                }
            });
        }
        // the scope only ends once every worker has stopped, so a panic in
        // watch() has to stop them before it can propagate
        while !stop.load(Ordering::Relaxed) {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut watch)) {
                Ok(false) => {}
                Ok(true) => {
                    abandoned.store(true, Ordering::Relaxed);
                    stop.store(true, Ordering::Relaxed);
                }
                Err(p) => {
                    *watch_panic.lock().unwrap() = Some(p);
                    stop.store(true, Ordering::Relaxed);
                }
            }
        }
    });
    if let Some(p) = watch_panic.into_inner().unwrap() {
        std::panic::resume_unwind(p);
    }
    if abandoned.load(Ordering::Relaxed) {
        return None;
    }
    let (v, nt, nonce, h) = found.into_inner().unwrap().expect("share search ended without a share");
    // the fast path must agree with the plain double SHA-256
    assert_eq!(header_hash(v, prev, root, nt, nbits, nonce), h, "midstate search disagrees with sha256d");
    println!("found share in {:.1}s on {threads} threads: {}", start.elapsed().as_secs_f64(), to_hex(&h));
    Some((v, nt, nonce))
}

/////////////////////////////////
// Channel work, as the pool's messages update it
/////////////////////////////////

#[derive(Clone, Default)]
struct Work {
    job_id: Option<u32>,
    version: u32,
    rolling: bool,
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    path: Vec<[u8; 32]>,
    merkle_root_std: [u8; 32],
    prev: Option<[u8; 32]>,
    min_ntime: u32,
    nbits: u32,
    target: [u8; 32],
    // once the search runs, updates get one line each
    quiet: bool,
}

impl Work {
    fn ready(&self) -> bool {
        self.job_id.is_some() && self.prev.is_some()
    }

    // Returns true for a SetNewPrevHash, which makes the work in progress stale.
    fn apply(&mut self, msg_type: u8, channel_msg: bool, payload: &mut [u8], channel_id: u32, standard: bool) -> bool {
        assert!(channel_msg, "job messages must carry the channel bit");
        match msg_type {
            MSG_NEW_EXTENDED_MINING_JOB => {
                let j: NewExtendedMiningJob = from_bytes(payload).expect("NewExtendedMiningJob");
                assert_eq!(j.channel_id, channel_id);
                assert!(!standard);
                if self.quiet {
                    println!("work update: NewExtendedMiningJob id={}", j.job_id);
                } else {
                    println!(
                        "NewExtendedMiningJob id={} future={} path={} prefix={} suffix={}",
                        j.job_id,
                        j.ntime_start.as_ref().is_none(),
                        j.merkle_path.clone().into_inner().len(),
                        j.coinbase_tx_prefix.len(),
                        j.coinbase_tx_suffix.len()
                    );
                }
                self.job_id = Some(j.job_id);
                self.version = j.version;
                self.rolling = j.version_rolling_allowed;
                self.prefix = j.coinbase_tx_prefix.as_bytes().to_vec();
                self.suffix = j.coinbase_tx_suffix.as_bytes().to_vec();
                self.path = j
                    .merkle_path
                    .into_inner()
                    .iter()
                    .map(|p| p.as_bytes().try_into().unwrap())
                    .collect();
                false
            }
            MSG_NEW_MINING_JOB => {
                let j: NewMiningJob = from_bytes(payload).expect("NewMiningJob");
                assert_eq!(j.channel_id, channel_id);
                assert!(standard);
                if self.quiet {
                    println!("work update: NewMiningJob id={}", j.job_id);
                } else {
                    println!("NewMiningJob id={} future={}", j.job_id, j.ntime_start.as_ref().is_none());
                }
                self.job_id = Some(j.job_id);
                self.version = j.version;
                self.merkle_root_std = j.merkle_root.as_bytes().try_into().unwrap();
                false
            }
            MSG_SET_NEW_PREV_HASH => {
                let p: SetNewPrevHash = from_bytes(payload).expect("SetNewPrevHash");
                assert_eq!(p.channel_id, channel_id);
                assert_eq!(Some(p.job_id), self.job_id, "SetNewPrevHash must reference the future job");
                self.prev = Some(p.prev_hash.as_bytes().try_into().unwrap());
                self.min_ntime = p.ntime_start;
                self.nbits = p.nbits;
                println!("SetNewPrevHash job={} nbits={:#x}", p.job_id, p.nbits);
                true
            }
            MSG_SET_TARGET => {
                let t: SetTarget = from_bytes(payload).expect("SetTarget");
                assert_eq!(t.channel_id, channel_id);
                self.target = t.target.as_bytes().try_into().unwrap();
                println!("SetTarget {}", to_hex(&self.target));
                false
            }
            other => panic!("unexpected message {other:#x}"),
        }
    }
}

/////////////////////////////////
// SRI initiator against sv2_pool_sim or the DATUM Gateway
/////////////////////////////////

// Noise NX as initiator, pinning the authority key unless it is "none"
fn handshake(addr: &str, authority: &str) -> Link {
    let mut stream = TcpStream::connect(addr).expect("connect");
    let initiator = if authority == "none" {
        Initiator::without_pk().expect("initiator")
    } else {
        Initiator::from_raw_k(parse_authority(authority)).expect("initiator")
    };
    let hs = Handshake::initiator(initiator);
    let (act1, hs) = hs.step_0().expect("step_0");
    stream.write_all(act1.payload()).expect("write act1");
    let mut act2 = [0u8; INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE];
    stream.read_exact(&mut act2).expect("read act2");
    let transport = hs.step_2(act2).expect("step_2: handshake or certificate rejected");
    let (enc, dec) = transport.split();
    Link::new(stream, enc, dec)
}

fn run_initiator(addr: &str, authority: &str, standard: bool) {
    let mut link = handshake(addr, authority);
    println!("handshake complete (authenticated={})", authority != "none");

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
    let (channel_id, target, extranonce_prefix, extranonce_size) = if standard {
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

    // From here on the pool's messages are read on their own thread, so a
    // SetNewPrevHash reaches the share search while it runs.
    let updates = link.split_reader();
    let mut work = Work { target, ..Work::default() };
    while !work.ready() {
        let (msg_type, channel_msg, mut payload) = updates.recv().expect("connection closed before the first job");
        work.apply(msg_type, channel_msg, &mut payload, channel_id, standard);
    }

    // mine one share on the active job, moving to the new one whenever the
    // pool announces a new previous block hash
    let extranonce: Vec<u8> = (0..extranonce_size).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
    let (job, version, ntime, nonce) = loop {
        let job = work.clone();
        let root = if standard {
            job.merkle_root_std
        } else {
            let mut cb = job.prefix.clone();
            cb.extend_from_slice(&extranonce_prefix);
            cb.extend_from_slice(&extranonce);
            cb.extend_from_slice(&job.suffix);
            merkle_root(&cb, &job.path)
        };
        work.quiet = true;
        let found = mine(job.version, job.rolling, &job.prev.unwrap(), &root, job.min_ntime, job.nbits, &job.target, || {
            match updates.recv_timeout(std::time::Duration::from_millis(100)) {
                Ok((msg_type, channel_msg, mut payload)) => work.apply(msg_type, channel_msg, &mut payload, channel_id, standard),
                Err(mpsc::RecvTimeoutError::Timeout) => false,
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("connection closed during the share search"),
            }
        });
        match found {
            Some((version, ntime, nonce)) => break (job, version, ntime, nonce),
            None => println!("SetNewPrevHash during the search: job {} is stale, moving to job {}", job.job_id.unwrap(), work.job_id.unwrap()),
        }
    };
    let job_id = job.job_id.unwrap();

    if standard {
        let s = SubmitSharesStandard {
            channel_id,
            sequence_number: 0,
            job_id,
            nonce,
            ntime,
            version,
        };
        link.send(s, MSG_SUBMIT_SHARES_STANDARD, true);
    } else {
        let s = SubmitSharesExtended {
            channel_id,
            sequence_number: 0,
            job_id,
            nonce,
            ntime,
            version,
            extranonce: B032::new(&extranonce).unwrap(),
        };
        link.send(s, MSG_SUBMIT_SHARES_EXTENDED, true);
    }

    // work updates may be queued ahead of the reply
    loop {
        let (msg_type, channel_msg, mut payload) = updates.recv().expect("connection closed before the share reply");
        match msg_type {
            MSG_SUBMIT_SHARES_SUCCESS => {
                let s: SubmitSharesSuccess = from_bytes(&mut payload).expect("SubmitSharesSuccess");
                assert_eq!(s.channel_id, channel_id);
                assert_eq!(s.last_sequence_number, 0);
                assert_eq!(s.new_submits_accepted_count, 1);
                println!("SubmitSharesSuccess sum={}", s.new_shares_sum);
                break;
            }
            MSG_SUBMIT_SHARES_ERROR => {
                let e: SubmitSharesError = from_bytes(&mut payload).expect("SubmitSharesError");
                panic!("share rejected: {}", e.error_code.as_utf8_or_hex());
            }
            _ => {
                work.apply(msg_type, channel_msg, &mut payload, channel_id, standard);
            }
        }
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

    let mut link = Link::new(stream, enc, dec);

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
        Some("conformance") => {
            let addr = args.get(2).expect("host:port");
            let authority = args.get(3).expect("authority");
            std::process::exit(conformance::run(addr, authority));
        }
        _ => {
            eprintln!("usage: sri_peer initiator <host:port> <authority|none> [standard]\n       sri_peer responder <port>\n       sri_peer conformance <host:port> <authority>");
            std::process::exit(2);
        }
    }
}
