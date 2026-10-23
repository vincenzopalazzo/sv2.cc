// sri_peer conformance: scenarios from the Mining Protocol Server suite of
// stratum-mining/interoperability-tests-sv2, run with the SRI crates against
// any SV2 pool endpoint.
//
// That repository catalogues the scenarios (COVERAGE.md, by ID such as
// C-SC-7 or M-SSE-1) but implements none of them yet.  This runs the ones a
// client can check against a server it does not control, each reported as
// PASS, FAIL or NOT EXERCISED with the reason; the exit status is 1 if any
// failed.  Protocol scenarios (the catalog's Θ1) run on fresh connections;
// the valid-share ones (Θ2) grind one share per channel type and submit it
// in an order that keeps every check meaningful: the invalid variants
// first, then the valid share, then its duplicate.  A share is at least
// difficulty 1, so point this at a node whose blocks are harder than that
// or the valid shares are also blocks (which works, but moves the tip).

use std::collections::HashSet;
use std::convert::TryInto;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use binary_sv2::{from_bytes, Str0255, B032, U256};
use common_messages_sv2::*;
use mining_sv2::*;

use super::{handshake, meets_target, merkle_root, mine, to_hex, Link, Work};

const REQUIRES_STANDARD_JOBS: u32 = 1 << 0;
const REQUIRES_WORK_SELECTION: u32 = 1 << 1;
const REQUIRES_VERSION_ROLLING: u32 = 1 << 2;
const ALL_FLAGS: u32 = REQUIRES_STANDARD_JOBS | REQUIRES_WORK_SELECTION | REQUIRES_VERSION_ROLLING;
const REPLY: Duration = Duration::from_secs(5);
// long enough for a pool to send routine job updates (the suite's gateway
// sends one every 5 s)
const OBSERVE: Duration = Duration::from_secs(12);

enum Outcome {
    Pass(String),
    Fail(String),
    NotExercised(String),
}

struct Report {
    rows: Vec<(&'static str, Outcome)>,
}

impl Report {
    fn add(&mut self, id: &'static str, o: Outcome) {
        let (tag, why) = match &o {
            Outcome::Pass(w) => ("PASS", w),
            Outcome::Fail(w) => ("FAIL", w),
            Outcome::NotExercised(w) => ("NOT EXERCISED", w),
        };
        println!("{tag:<13} {id:<10} {why}");
        self.rows.push((id, o));
    }
    fn check(&mut self, id: &'static str, ok: bool, pass: String, fail: String) {
        self.add(id, if ok { Outcome::Pass(pass) } else { Outcome::Fail(fail) });
    }
}

/////////////////////////////////
// Connections and the checks every received frame goes through
/////////////////////////////////

enum Got {
    Msg(u8, bool, Vec<u8>),
    Timeout,
    Closed,
}

// GEN-1, GEN-3 and GEN-4 apply to every frame of the run
#[derive(Default)]
struct Watch {
    frames: usize,
    gen1: Vec<String>,
    gen3: Vec<String>,
    gen4: Vec<String>,
    errors_seen: usize,
}

fn expected_channel_bit(t: u8) -> Option<bool> {
    Some(match t {
        MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS => CHANNEL_BIT_SETUP_CONNECTION_SUCCESS,
        MESSAGE_TYPE_SETUP_CONNECTION_ERROR => CHANNEL_BIT_SETUP_CONNECTION_ERROR,
        MESSAGE_TYPE_CHANNEL_ENDPOINT_CHANGED => CHANNEL_BIT_CHANNEL_ENDPOINT_CHANGED,
        MESSAGE_TYPE_RECONNECT => CHANNEL_BIT_RECONNECT,
        MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS => CHANNEL_BIT_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
        MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR => CHANNEL_BIT_OPEN_MINING_CHANNEL_ERROR,
        MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS => CHANNEL_BIT_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
        MESSAGE_TYPE_NEW_MINING_JOB => CHANNEL_BIT_NEW_MINING_JOB,
        MESSAGE_TYPE_UPDATE_CHANNEL_ERROR => CHANNEL_BIT_UPDATE_CHANNEL_ERROR,
        MESSAGE_TYPE_CLOSE_CHANNEL => CHANNEL_BIT_CLOSE_CHANNEL,
        MESSAGE_TYPE_SET_EXTRANONCE_PREFIX => CHANNEL_BIT_SET_EXTRANONCE_PREFIX,
        MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS => CHANNEL_BIT_SUBMIT_SHARES_SUCCESS,
        MESSAGE_TYPE_SUBMIT_SHARES_ERROR => CHANNEL_BIT_SUBMIT_SHARES_ERROR,
        MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB => CHANNEL_BIT_NEW_EXTENDED_MINING_JOB,
        MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH => CHANNEL_BIT_MINING_SET_NEW_PREV_HASH,
        MESSAGE_TYPE_SET_TARGET => CHANNEL_BIT_SET_TARGET,
        MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_SUCCESS => CHANNEL_BIT_SET_CUSTOM_MINING_JOB_SUCCESS,
        MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_ERROR => CHANNEL_BIT_SET_CUSTOM_MINING_JOB_ERROR,
        MESSAGE_TYPE_SET_GROUP_CHANNEL => CHANNEL_BIT_SET_GROUP_CHANNEL,
        _ => return None,
    })
}

// the error_code of an error message, if t is one
fn error_code(t: u8, payload: &mut [u8]) -> Option<Vec<u8>> {
    let code: Str0255 = match t {
        MESSAGE_TYPE_SETUP_CONNECTION_ERROR => from_bytes::<SetupConnectionError>(payload).ok()?.error_code,
        MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR => from_bytes::<OpenMiningChannelError>(payload).ok()?.error_code,
        MESSAGE_TYPE_UPDATE_CHANNEL_ERROR => from_bytes::<UpdateChannelError>(payload).ok()?.error_code,
        MESSAGE_TYPE_SUBMIT_SHARES_ERROR => from_bytes::<SubmitSharesError>(payload).ok()?.error_code,
        _ => return None,
    };
    Some(code.as_bytes().to_vec())
}

fn code_text(code: &[u8]) -> String {
    String::from_utf8_lossy(code).into_owned()
}

struct Conn {
    link: Link,
    rx: mpsc::Receiver<(u8, bool, Vec<u8>)>,
    // channels this connection opened; GEN-4 checks channel messages against them
    open: HashSet<u32>,
    // a channel id we submitted to on purpose without opening it
    probe_id: Option<u32>,
    name: &'static str,
}

impl Conn {
    fn new(addr: &str, authority: &str, name: &'static str) -> Conn {
        let mut link = handshake(addr, authority);
        let rx = link.split_reader();
        Conn { link, rx, open: HashSet::new(), probe_id: None, name }
    }

    fn next(&mut self, w: &mut Watch, timeout: Duration) -> Got {
        match self.rx.recv_timeout(timeout) {
            Ok((t, ch, payload)) => {
                w.frames += 1;
                if let Some(want) = expected_channel_bit(t) {
                    if want != ch {
                        w.gen1.push(format!("{}: message {t:#04x} with channel bit {ch}", self.name));
                    }
                }
                if let Some(code) = error_code(t, &mut payload.clone()) {
                    w.errors_seen += 1;
                    if !code.iter().all(|b| (0x20..0x7f).contains(b)) {
                        w.gen3.push(format!("{}: message {t:#04x} error code {}", self.name, to_hex(&code)));
                    }
                }
                if ch && payload.len() >= 4 {
                    let id = u32::from_le_bytes(payload[..4].try_into().unwrap());
                    if !self.open.contains(&id) && self.probe_id != Some(id) {
                        w.gen4.push(format!("{}: message {t:#04x} for channel {id}, open: {:?}", self.name, self.open));
                    }
                }
                Got::Msg(t, ch, payload)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Got::Timeout,
            Err(mpsc::RecvTimeoutError::Disconnected) => Got::Closed,
        }
    }

    fn setup(&mut self, w: &mut Watch, protocol: Protocol, min_version: u16, max_version: u16, flags: u32, long_strings: bool) -> Got {
        let long = "x".repeat(255);
        let (vendor, hw, fw, dev): (&str, &str, &str, &str) = if long_strings {
            (&long, &long, &long, &long)
        } else {
            ("SRI", "sri_peer", "conformance", "")
        };
        let m = SetupConnection {
            protocol,
            min_version,
            max_version,
            flags,
            endpoint_host: "127.0.0.1".try_into().unwrap(),
            endpoint_port: 0,
            vendor: vendor.try_into().unwrap(),
            hardware_version: hw.try_into().unwrap(),
            firmware: fw.try_into().unwrap(),
            device_id: dev.try_into().unwrap(),
        };
        self.link.send(m, MESSAGE_TYPE_SETUP_CONNECTION, CHANNEL_BIT_SETUP_CONNECTION);
        self.next(w, REPLY)
    }

    // SetupConnection for the mining protocol, version 2, must succeed
    fn ready(addr: &str, authority: &str, w: &mut Watch, flags: u32, name: &'static str) -> Conn {
        let mut c = Conn::new(addr, authority, name);
        match c.setup(w, Protocol::MiningProtocol, 2, 2, flags, false) {
            Got::Msg(MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS, _, _) => c,
            Got::Msg(t, _, mut p) => panic!("{name}: SetupConnection flags {flags:#x} refused: {t:#04x} {:?}", error_code(t, &mut p).map(|c| code_text(&c))),
            _ => panic!("{name}: no reply to SetupConnection"),
        }
    }
}

impl Drop for Conn {
    // the reader thread holds a clone of the socket; shutting it down ends
    // that thread and the connection
    fn drop(&mut self) {
        let _ = self.link.stream.shutdown(std::net::Shutdown::Both);
    }
}

fn describe(got: &Got) -> String {
    match got {
        Got::Msg(t, _, p) => {
            let mut p = p.clone();
            match error_code(*t, &mut p) {
                Some(code) => format!("{t:#04x} \"{}\"", code_text(&code)),
                None => format!("{t:#04x}"),
            }
        }
        Got::Timeout => "no reply".into(),
        Got::Closed => "connection closed".into(),
    }
}

// target of difficulty 2^shift: difficulty 1 is 0xffff << 208
fn target_for_diff_pow2(shift: u32) -> [u8; 32] {
    let mut t = [0u8; 32];
    for i in (208 - shift)..(224 - shift) {
        t[i as usize / 8] |= 1 << (i % 8);
    }
    t
}

fn random_request_id() -> u32 {
    rand::random::<u32>() | 1
}

/////////////////////////////////
// Channel opens and the jobs that follow
/////////////////////////////////

struct Opened {
    channel_id: u32,
    target: [u8; 32],
    prefix: Vec<u8>,
    extranonce_size: u16,
}

// what the scenarios about job delivery need from a stream of messages
#[derive(Default)]
struct JobLog {
    first: Option<(u8, bool)>, // first message after the open: type, future job
    future_jobs: HashSet<u32>,
    snph_unknown: Vec<u32>,
    valid_jobs: HashSet<u32>, // jobs since the last SetNewPrevHash
    collisions: Vec<u32>,
    snph_ntime: Option<u32>,
    early_active: Vec<(u32, u32)>, // (job_id, ntime_start) below the SetNewPrevHash
    jobs: usize,
    snphs: usize,
    extended_jobs: usize,
    standard_jobs: usize,
    rolling_off: Vec<u32>,
    coinbase_bad: Vec<String>,
}

impl JobLog {
    fn feed(&mut self, t: u8, payload: &mut [u8], o: &Opened, rolling_required: bool) {
        let first = self.first.is_none();
        match t {
            MESSAGE_TYPE_NEW_MINING_JOB | MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB => {
                let (job_id, ntime_start) = if t == MESSAGE_TYPE_NEW_MINING_JOB {
                    let j: NewMiningJob = from_bytes(payload).expect("NewMiningJob");
                    self.standard_jobs += 1;
                    (j.job_id, j.ntime_start.into_inner())
                } else {
                    let j: NewExtendedMiningJob = from_bytes(payload).expect("NewExtendedMiningJob");
                    self.extended_jobs += 1;
                    if rolling_required && !j.version_rolling_allowed {
                        self.rolling_off.push(j.job_id);
                    }
                    if let Err(e) = check_coinbase(j.coinbase_tx_prefix.as_bytes(), &o.prefix, o.extranonce_size, j.coinbase_tx_suffix.as_bytes()) {
                        self.coinbase_bad.push(format!("job {}: {e}", j.job_id));
                    }
                    (j.job_id, j.ntime_start.into_inner())
                };
                self.jobs += 1;
                if first {
                    self.first = Some((t, ntime_start.is_none()));
                }
                if self.valid_jobs.contains(&job_id) {
                    self.collisions.push(job_id);
                }
                self.valid_jobs.insert(job_id);
                match ntime_start {
                    None => {
                        self.future_jobs.insert(job_id);
                    }
                    Some(n) => {
                        if let Some(s) = self.snph_ntime {
                            if n < s {
                                self.early_active.push((job_id, n));
                            }
                        }
                    }
                }
            }
            MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH => {
                let p: SetNewPrevHash = from_bytes(payload).expect("SetNewPrevHash");
                self.snphs += 1;
                if first {
                    self.first = Some((t, false));
                }
                if !self.future_jobs.contains(&p.job_id) {
                    self.snph_unknown.push(p.job_id);
                }
                // the activated job stays valid; every other one is gone
                self.valid_jobs.retain(|j| *j == p.job_id);
                self.future_jobs.clear();
                self.snph_ntime = Some(p.ntime_start);
            }
            _ => {
                if first {
                    self.first = Some((t, false));
                }
            }
        }
    }
}

fn read_varint(b: &[u8], pos: &mut usize) -> Result<u64, String> {
    let n = *b.get(*pos).ok_or("truncated")?;
    *pos += 1;
    let size = match n {
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
        _ => return Ok(n as u64),
    };
    let v = b.get(*pos..*pos + size).ok_or("truncated")?;
    *pos += size;
    Ok(v.iter().rev().fold(0u64, |a, x| (a << 8) | *x as u64))
}

// M-NEMJ-5: the coinbase an extended job describes must parse as a
// transaction without BIP141 marker, flag or witness
fn check_coinbase(prefix: &[u8], ex_prefix: &[u8], ex_size: u16, suffix: &[u8]) -> Result<(), String> {
    let mut cb = prefix.to_vec();
    cb.extend_from_slice(ex_prefix);
    cb.extend(std::iter::repeat(0u8).take(ex_size as usize));
    cb.extend_from_slice(suffix);
    let mut pos = 4;
    if cb.get(4) == Some(&0) {
        return Err("BIP141 marker after the version".into());
    }
    if read_varint(&cb, &mut pos)? != 1 {
        return Err("coinbase does not have exactly one input".into());
    }
    if cb.get(pos..pos + 36) != Some(&[[0u8; 32].as_slice(), &[0xff; 4]].concat()[..]) {
        return Err("first input is not the null prevout".into());
    }
    pos += 36;
    let n = read_varint(&cb, &mut pos)? as usize;
    pos += n + 4;
    let outs = read_varint(&cb, &mut pos)?;
    for _ in 0..outs {
        pos += 8;
        let n = read_varint(&cb, &mut pos)? as usize;
        pos += n;
    }
    pos += 4;
    if pos != cb.len() {
        return Err(format!("{} bytes left over after the locktime", cb.len() as i64 - pos as i64));
    }
    Ok(())
}

// The reply to a channel open.  On a connection that already has a
// channel, its work messages may come first; skip_work passes over them.
fn open_reply(c: &mut Conn, w: &mut Watch, skip_work: bool) -> Got {
    let deadline = Instant::now() + REPLY;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match c.next(w, left) {
            Got::Msg(MESSAGE_TYPE_NEW_MINING_JOB | MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB | MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH | MESSAGE_TYPE_SET_TARGET, _, _) if skip_work => continue,
            other => return other,
        }
    }
}

fn open_standard(c: &mut Conn, w: &mut Watch, request_id: u32, max_target: [u8; 32], skip_work: bool) -> Result<(u32, Opened), Got> {
    let m = OpenStandardMiningChannel {
        request_id,
        user_identity: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.conformance".try_into().unwrap(),
        nominal_hash_rate: 1.0e6,
        max_target: U256::new(&max_target).unwrap(),
    };
    c.link.send(m, MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL, CHANNEL_BIT_OPEN_STANDARD_MINING_CHANNEL);
    match open_reply(c, w, skip_work) {
        Got::Msg(MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, _, mut p) => {
            let ok: OpenStandardMiningChannelSuccess = from_bytes(&mut p).expect("OpenStandardMiningChannelSuccess");
            c.open.insert(ok.channel_id);
            Ok((ok.request_id, Opened { channel_id: ok.channel_id, target: ok.target.as_bytes().try_into().unwrap(), prefix: ok.extranonce_prefix.as_bytes().to_vec(), extranonce_size: 0 }))
        }
        other => Err(other),
    }
}

fn open_extended(c: &mut Conn, w: &mut Watch, request_id: u32, max_target: [u8; 32], min_extranonce_size: u16, skip_work: bool) -> Result<(u32, Opened), Got> {
    let m = OpenExtendedMiningChannel {
        request_id,
        user_identity: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.conformance".try_into().unwrap(),
        nominal_hash_rate: 1.0e6,
        max_target: U256::new(&max_target).unwrap(),
        min_extranonce_size,
    };
    c.link.send(m, MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL, CHANNEL_BIT_OPEN_EXTENDED_MINING_CHANNEL);
    match open_reply(c, w, skip_work) {
        Got::Msg(MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, _, mut p) => {
            let ok: OpenExtendedMiningChannelSuccess = from_bytes(&mut p).expect("OpenExtendedMiningChannelSuccess");
            c.open.insert(ok.channel_id);
            Ok((ok.request_id, Opened { channel_id: ok.channel_id, target: ok.target.as_bytes().try_into().unwrap(), prefix: ok.extranonce_prefix.as_bytes().to_vec(), extranonce_size: ok.extranonce_size }))
        }
        other => Err(other),
    }
}

/////////////////////////////////
// Scenarios
/////////////////////////////////

fn setup_scenarios(addr: &str, auth: &str, w: &mut Watch, r: &mut Report) {
    // C-SCS-2
    let mut c = Conn::new(addr, auth, "setup");
    let got = c.setup(w, Protocol::MiningProtocol, 2, 2, REQUIRES_VERSION_ROLLING, false);
    match got {
        Got::Msg(MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS, _, mut p) => {
            let ok: SetupConnectionSuccess = from_bytes(&mut p).expect("SetupConnectionSuccess");
            r.check("C-SCS-2", ok.used_version == 2, "used_version 2 for (2,2)".into(), format!("used_version {} for (2,2)", ok.used_version));
        }
        other => r.add("C-SCS-2", Outcome::Fail(format!("(2,2) got {}", describe(&other)))),
    }

    // C-SC-7: protocols a Mining Protocol Server does not serve.  Protocol
    // 3 cannot be encoded with SRI's Protocol type, so only 1 and 2 are sent.
    let mut seen = Vec::new();
    let mut ok = true;
    for (p, name) in [(Protocol::JobDeclarationProtocol, "job declaration"), (Protocol::TemplateDistributionProtocol, "template distribution")] {
        let mut c = Conn::new(addr, auth, "setup");
        let got = c.setup(w, p, 2, 2, 0, false);
        ok &= matches!(got, Got::Msg(MESSAGE_TYPE_SETUP_CONNECTION_ERROR, _, _));
        seen.push(format!("{name}: {}", describe(&got)));
    }
    r.check("C-SC-7", ok, seen.join(", "), seen.join(", "));

    // C-SC-8
    let mut seen = Vec::new();
    let mut ok = true;
    for (lo, hi) in [(3u16, 3u16), (3, 2), (1, 1)] {
        let mut c = Conn::new(addr, auth, "setup");
        let got = c.setup(w, Protocol::MiningProtocol, lo, hi, 0, false);
        ok &= matches!(got, Got::Msg(MESSAGE_TYPE_SETUP_CONNECTION_ERROR, _, _));
        seen.push(format!("({lo},{hi}): {}", describe(&got)));
    }
    r.check("C-SC-8", ok, seen.join(", "), seen.join(", "));

    // C-SC-9
    let mut c = Conn::new(addr, auth, "setup");
    let got = c.setup(w, Protocol::MiningProtocol, 2, 2, 0, true);
    r.check("C-SC-9", matches!(got, Got::Msg(MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS, _, _)), "255-byte vendor, hardware, firmware and device id accepted".into(), format!("255-byte strings got {}", describe(&got)));

    // which single flags are refused, then the all-flags probe (C-SCE-1/2/3)
    let mut refused = 0u32;
    for bit in [REQUIRES_STANDARD_JOBS, REQUIRES_WORK_SELECTION, REQUIRES_VERSION_ROLLING] {
        let mut c = Conn::new(addr, auth, "setup");
        if matches!(c.setup(w, Protocol::MiningProtocol, 2, 2, bit, false), Got::Msg(MESSAGE_TYPE_SETUP_CONNECTION_ERROR, _, _)) {
            refused |= bit;
        }
    }
    // C-SC-4: a server that serves standard channels takes standard-jobs clients
    r.check("C-SC-4", refused & REQUIRES_STANDARD_JOBS == 0, "REQUIRES_STANDARD_JOBS accepted".into(), "REQUIRES_STANDARD_JOBS refused".into());
    let mut probes = Vec::new();
    for _ in 0..3 {
        let mut c = Conn::new(addr, auth, "setup");
        let got = c.setup(w, Protocol::MiningProtocol, 2, 2, ALL_FLAGS, false);
        probes.push(match got {
            Got::Msg(MESSAGE_TYPE_SETUP_CONNECTION_ERROR, _, mut p) => {
                let e: SetupConnectionError = from_bytes(&mut p).expect("SetupConnectionError");
                Some((e.flags, code_text(e.error_code.as_bytes())))
            }
            _ => None,
        });
    }
    match &probes[0] {
        None if refused == 0 => r.add("C-SCE-1", Outcome::NotExercised("every flag is supported, the all-flags probe succeeds".into())),
        None => r.add("C-SCE-1", Outcome::Fail(format!("single-flag probes refuse {refused:#x} but all flags together were accepted"))),
        Some((flags, code)) => r.check(
            "C-SCE-1",
            *flags == refused,
            format!("SetupConnection.Error flags {flags:#x} (\"{code}\") are exactly the refused set"),
            format!("SetupConnection.Error flags {flags:#x} (\"{code}\"), but the single-flag probes refuse {refused:#x}; §3.6.3: the server MUST provide the full set of flags it does not support"),
        ),
    }
    r.check("C-SCE-2", probes.windows(2).all(|p| p[0] == p[1]), "three all-flags probes answered identically".into(), format!("all-flags probes differ: {probes:?}"));
    if refused & REQUIRES_STANDARD_JOBS == 0 {
        r.add("C-SCE-3", Outcome::NotExercised("REQUIRES_STANDARD_JOBS is accepted".into()));
    } else {
        let mut c = Conn::new(addr, auth, "setup");
        let got = c.setup(w, Protocol::MiningProtocol, 2, 2, REQUIRES_STANDARD_JOBS, false);
        let flags = match got {
            Got::Msg(MESSAGE_TYPE_SETUP_CONNECTION_ERROR, _, mut p) => from_bytes::<SetupConnectionError>(&mut p).map(|e| e.flags).unwrap_or(0),
            _ => 0,
        };
        r.check("C-SCE-3", flags & REQUIRES_STANDARD_JOBS != 0, "refusal reports bit 0".into(), format!("refusal flags {flags:#x} lack bit 0"));
    }
}

fn channel_scenarios(addr: &str, auth: &str, w: &mut Watch, r: &mut Report) {
    // max_target of difficulty 2, so a server that ignores it shows
    let max_target = target_for_diff_pow2(1);

    let mut sc = Conn::ready(addr, auth, w, REQUIRES_STANDARD_JOBS | REQUIRES_VERSION_ROLLING, "standard");
    let req = random_request_id();
    let std_open = open_standard(&mut sc, w, req, max_target, false);
    r.check("M-OSMC-3", std_open.is_ok() || matches!(std_open, Err(Got::Msg(MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR, _, _))), "OpenStandardMiningChannel answered".into(), format!("OpenStandardMiningChannel got {}", std_open.as_ref().err().map(describe).unwrap_or_default()));

    let mut ec = Conn::ready(addr, auth, w, REQUIRES_VERSION_ROLLING, "extended");
    let ereq = random_request_id();
    let ext_open = open_extended(&mut ec, w, ereq, max_target, 8, false);
    r.check("M-OEMC-2", ext_open.is_ok() || matches!(ext_open, Err(Got::Msg(MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR, _, _))), "OpenExtendedMiningChannel answered".into(), format!("OpenExtendedMiningChannel got {}", ext_open.as_ref().err().map(describe).unwrap_or_default()));
    r.check("M-OEMC-1", ext_open.is_ok(), "extended channel opened".into(), format!("extended channel refused: {}", ext_open.as_ref().err().map(describe).unwrap_or_default()));

    let (Ok((sreq, so)), Ok((ereq2, eo))) = (std_open, ext_open) else {
        println!("channel scenarios stop: a channel did not open");
        return;
    };
    r.check("M-OSMCS-1", sreq == req, format!("request_id {req} echoed"), format!("request_id {req}, success carries {sreq}"));
    r.check("M-OSMC-1", meets_target(&so.target, &max_target), "target within max_target (difficulty 2)".into(), format!("target {} above max_target {}", to_hex(&so.target), to_hex(&max_target)));
    r.check("M-OEMCS-1", ereq2 == ereq, format!("request_id {ereq} echoed"), format!("request_id {ereq}, success carries {ereq2}"));
    r.check("M-OEMCS-7", meets_target(&eo.target, &max_target), "target within max_target (difficulty 2)".into(), format!("target {} above max_target {}", to_hex(&eo.target), to_hex(&max_target)));
    r.check("M-OEMCS-3", eo.extranonce_size >= 8, format!("extranonce_size {} for min 8", eo.extranonce_size), format!("extranonce_size {} for min 8", eo.extranonce_size));

    // M-OEMCS-6, on its own connection: 33 rollable bytes cannot exist
    let mut c33 = Conn::ready(addr, auth, w, REQUIRES_VERSION_ROLLING, "extended-33");
    let got33 = open_extended(&mut c33, w, random_request_id(), [0xff; 32], 33, false);
    let fits = eo.extranonce_size <= 32 && eo.prefix.len() + eo.extranonce_size as usize <= 32;
    match &got33 {
        Err(g @ Got::Msg(MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR, _, _)) => r.check("M-OEMCS-6", fits, format!("min_extranonce_size 33 refused ({}); the granted 8 fits in 32", describe(g)), "granted extranonce does not fit in 32 bytes".into()),
        Ok((_, o)) => r.add("M-OEMCS-6", Outcome::Fail(format!("min_extranonce_size 33 accepted with extranonce_size {}", o.extranonce_size))),
        Err(other) => r.add("M-OEMCS-6", Outcome::Fail(format!("min_extranonce_size 33 got {}", describe(other)))),
    }
    drop(c33);

    // every message on both connections, in order, for the job scenarios
    let mut slog = JobLog::default();
    let mut elog = JobLog::default();
    let deadline = Instant::now() + OBSERVE;
    while Instant::now() < deadline {
        for (c, log, o, rolling) in [(&mut sc, &mut slog, &so, false), (&mut ec, &mut elog, &eo, true)] {
            if let Got::Msg(t, ch, mut p) = c.next(w, Duration::from_millis(50)) {
                if ch && p.len() >= 4 && u32::from_le_bytes(p[..4].try_into().unwrap()) == o.channel_id {
                    log.feed(t, &mut p, o, rolling);
                }
            }
        }
    }
    for (name, log, std) in [("standard", &slog, true), ("extended", &elog, false)] {
        let (id1, id2, id3, id4, id6) = if std {
            ("M-NMJ-1", "M-NMJ-2", "M-NMJ-3", "M-NMJ-4", "M-SNPH-1")
        } else {
            ("M-NEMJ-1", "M-NEMJ-2", "M-NEMJ-3", "M-NEMJ-6", "M-SNPH-1")
        };
        let job_type = if std { MESSAGE_TYPE_NEW_MINING_JOB } else { MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB };
        match log.first {
            Some((t, future)) => {
                r.check(id1, t == job_type, format!("{name}: first message after the open is the job"), format!("{name}: first message after the open is {t:#04x}"));
                if t == job_type {
                    r.check(id2, future, format!("{name}: first job is a future job"), format!("{name}: first job has ntime_start set"));
                }
            }
            None => r.add(id1, Outcome::Fail(format!("{name}: no message in {}s after the open", OBSERVE.as_secs()))),
        }
        let wrong_kind = if std { log.extended_jobs } else { log.standard_jobs };
        r.check(id3, wrong_kind == 0, format!("{name}: {} jobs, all of the channel's kind", log.jobs), format!("{name}: {wrong_kind} jobs of the other kind"));
        r.check(id4, log.collisions.is_empty(), format!("{name}: {} jobs over {} s, no job_id reused while valid", log.jobs, OBSERVE.as_secs()), format!("{name}: job_id reused while valid: {:?}", log.collisions));
        if log.snphs == 0 {
            r.add(id6, Outcome::Fail(format!("{name}: no SetNewPrevHash")));
        } else {
            r.check(id6, log.snph_unknown.is_empty(), format!("{name}: SetNewPrevHash activates a future job"), format!("{name}: SetNewPrevHash for jobs never sent as future: {:?}", log.snph_unknown));
        }
    }
    r.check("M-NMJ-6", slog.early_active.is_empty(), "standard: active jobs never start before the SetNewPrevHash ntime".into(), format!("active jobs below the SetNewPrevHash ntime_start: {:?}", slog.early_active));
    r.check("M-NEMJ-4", slog.extended_jobs == 0, "no NewExtendedMiningJob on the REQUIRES_STANDARD_JOBS connection".into(), format!("{} NewExtendedMiningJob on a REQUIRES_STANDARD_JOBS connection", slog.extended_jobs));
    r.check("M-NEMJ-8", elog.rolling_off.is_empty() && elog.extended_jobs > 0, format!("{} extended jobs, all with version_rolling_allowed", elog.extended_jobs), format!("jobs without version rolling after REQUIRES_VERSION_ROLLING: {:?}", elog.rolling_off));
    r.check("M-NEMJ-5", elog.coinbase_bad.is_empty() && elog.extended_jobs > 0, format!("{} extended jobs, every coinbase a stripped transaction", elog.extended_jobs), format!("{:?}", elog.coinbase_bad));

    // uniqueness: a second channel on the same connection if the server
    // takes one, and channels on other connections either way
    let second_std = open_standard(&mut sc, w, random_request_id(), [0xff; 32], true);
    let second_ext = open_extended(&mut ec, w, random_request_id(), [0xff; 32], 8, true);
    let mut sc2 = Conn::ready(addr, auth, w, REQUIRES_STANDARD_JOBS | REQUIRES_VERSION_ROLLING, "standard-2");
    let other_std = open_standard(&mut sc2, w, random_request_id(), [0xff; 32], false).ok();
    let mut ec2 = Conn::ready(addr, auth, w, REQUIRES_VERSION_ROLLING, "extended-2");
    let other_ext = open_extended(&mut ec2, w, random_request_id(), [0xff; 32], 8, false).ok();
    let same_conn = |res: &Result<(u32, Opened), Got>, first: &Opened, id_scn: &'static str, r: &mut Report| match res {
        Ok((_, o)) => r.check(id_scn, o.channel_id != first.channel_id, format!("second channel on the connection got id {}", o.channel_id), format!("second channel reuses id {}", o.channel_id)),
        Err(g @ Got::Msg(MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR, _, _)) => r.add(id_scn, Outcome::NotExercised(format!("the server refuses a second channel on one connection: {}", describe(g)))),
        Err(other) => r.add(id_scn, Outcome::Fail(format!("second channel got {}", describe(other)))),
    };
    same_conn(&second_std, &so, "M-OSMCS-2", r);
    same_conn(&second_ext, &eo, "M-OEMCS-2", r);
    match other_std {
        Some((_, o)) => r.check("M-OSMCS-3", o.prefix != so.prefix, format!("prefixes differ across connections ({} / {})", to_hex(&so.prefix), to_hex(&o.prefix)), format!("same prefix {} on two connections", to_hex(&o.prefix))),
        None => r.add("M-OSMCS-3", Outcome::NotExercised("second standard connection got no channel".into())),
    }
    match other_ext {
        Some((_, o)) => r.check("M-OEMCS-5", o.prefix != eo.prefix, format!("prefixes differ across connections ({} / {})", to_hex(&eo.prefix), to_hex(&o.prefix)), format!("same prefix {} on two connections", to_hex(&o.prefix))),
        None => r.add("M-OEMCS-5", Outcome::NotExercised("second extended connection got no channel".into())),
    }
}

/////////////////////////////////
// Valid-share scenarios
/////////////////////////////////

// Open a channel, wait for its first active job and grind one share on it,
// following SetNewPrevHash.  Returns the job and (version, ntime, nonce).
fn grind(c: &mut Conn, w: &mut Watch, standard: bool) -> (Opened, Work, Vec<u8>, (u32, u32, u32)) {
    let opened = if standard {
        open_standard(c, w, random_request_id(), [0xff; 32], false)
    } else {
        open_extended(c, w, random_request_id(), [0xff; 32], 8, false)
    };
    let (_, o) = opened.unwrap_or_else(|g| panic!("{}: channel refused: {}", c.name, describe(&g)));
    let mut work = Work { target: o.target, ..Work::default() };
    while !work.ready() {
        match c.next(w, REPLY) {
            Got::Msg(t, ch, mut p) => {
                work.apply(t, ch, &mut p, o.channel_id, standard);
            }
            other => panic!("{}: waiting for the first job: {}", c.name, describe(&other)),
        }
    }
    let extranonce: Vec<u8> = (0..o.extranonce_size).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
    loop {
        let job = work.clone();
        let root = if standard {
            job.merkle_root_std
        } else {
            let mut cb = job.prefix.clone();
            cb.extend_from_slice(&o.prefix);
            cb.extend_from_slice(&extranonce);
            cb.extend_from_slice(&job.suffix);
            merkle_root(&cb, &job.path)
        };
        work.quiet = true;
        // version bits are rolled on both kinds: the connection asked for
        // REQUIRES_VERSION_ROLLING, which covers M-NMJ-5 and M-NEMJ-7
        let found = mine(job.version, true, &job.prev.unwrap(), &root, job.min_ntime, job.nbits, &job.target, || match c.next(w, Duration::from_millis(100)) {
            Got::Msg(t, ch, mut p) => work.apply(t, ch, &mut p, o.channel_id, standard),
            Got::Timeout => false,
            Got::Closed => panic!("connection closed during the share search"),
        });
        if let Some(s) = found {
            return (o, job, extranonce, s);
        }
    }
}

fn submit(c: &mut Conn, standard: bool, channel_id: u32, seq: u32, job: &Work, extranonce: &[u8], share: (u32, u32, u32)) {
    let (version, ntime, nonce) = share;
    let job_id = job.job_id.unwrap();
    if standard {
        c.link.send(SubmitSharesStandard { channel_id, sequence_number: seq, job_id, nonce, ntime, version }, MESSAGE_TYPE_SUBMIT_SHARES_STANDARD, CHANNEL_BIT_SUBMIT_SHARES_STANDARD);
    } else {
        c.link.send(SubmitSharesExtended { channel_id, sequence_number: seq, job_id, nonce, ntime, version, extranonce: B032::new(extranonce).unwrap() }, MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED, CHANNEL_BIT_SUBMIT_SHARES_EXTENDED);
    }
}

// the reply to a submit, skipping work updates
fn share_reply(c: &mut Conn, w: &mut Watch) -> Got {
    let deadline = Instant::now() + REPLY;
    while Instant::now() < deadline {
        match c.next(w, deadline.saturating_duration_since(Instant::now())) {
            Got::Msg(t @ (MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS | MESSAGE_TYPE_SUBMIT_SHARES_ERROR), ch, p) => return Got::Msg(t, ch, p),
            Got::Msg(..) => continue,
            other => return other,
        }
    }
    Got::Timeout
}

fn is_error(g: &Got) -> bool {
    matches!(g, Got::Msg(MESSAGE_TYPE_SUBMIT_SHARES_ERROR, _, _))
}

fn share_scenarios(addr: &str, auth: &str, w: &mut Watch, r: &mut Report) {
    // extended
    let mut ec = Conn::ready(addr, auth, w, REQUIRES_VERSION_ROLLING, "extended-shares");
    let (eo, job, en, share) = grind(&mut ec, w, false);
    println!("extended share ground: version {:#x} ntime {} nonce {:#x}", share.0, share.1, share.2);
    let bogus = eo.channel_id ^ 0x5a5a_5a5a;
    ec.probe_id = Some(bogus);
    submit(&mut ec, false, bogus, 1, &job, &en, share);
    let g = share_reply(&mut ec, w);
    r.check("M-SSE-6", is_error(&g), format!("valid share on a never-opened channel refused: {}", describe(&g)), format!("valid share on a never-opened channel got {}", describe(&g)));
    submit(&mut ec, false, eo.channel_id, 2, &job, &en, (share.0, share.1, share.2 ^ 0x8000_0000));
    let g = share_reply(&mut ec, w);
    r.check("M-SSE-2", is_error(&g), format!("share above target refused: {} (a changed nonce, not one just above target)", describe(&g)), format!("share above target got {}", describe(&g)));
    submit(&mut ec, false, eo.channel_id, 3, &job, &en, share);
    let g = share_reply(&mut ec, w);
    let ok = matches!(g, Got::Msg(MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS, _, _));
    r.check("M-SSE-1", ok, "valid share accepted".into(), format!("valid share got {}", describe(&g)));
    let rolled = share.0 & super::VERSION_ROLLING_MASK != job.version & super::VERSION_ROLLING_MASK;
    r.check("M-NEMJ-7", ok && rolled, format!("accepted with rolled version {:#x} (job {:#x})", share.0, job.version), format!("share with rolled version {:#x}: {}", share.0, describe(&g)));
    submit(&mut ec, false, eo.channel_id, 4, &job, &en, share);
    let g = share_reply(&mut ec, w);
    r.check("M-SSE-5", is_error(&g), format!("duplicate refused: {}", describe(&g)), format!("duplicate got {}", describe(&g)));

    // standard
    let mut sc = Conn::ready(addr, auth, w, REQUIRES_STANDARD_JOBS | REQUIRES_VERSION_ROLLING, "standard-shares");
    let (so, job, _, share) = grind(&mut sc, w, true);
    println!("standard share ground: version {:#x} ntime {} nonce {:#x}", share.0, share.1, share.2);
    let bogus = so.channel_id ^ 0x5a5a_5a5a;
    sc.probe_id = Some(bogus);
    submit(&mut sc, true, bogus, 1, &job, &[], share);
    let g = share_reply(&mut sc, w);
    r.check("M-SSS-5", is_error(&g), format!("valid share on a never-opened channel refused: {}", describe(&g)), format!("valid share on a never-opened channel got {}", describe(&g)));
    submit(&mut sc, false, so.channel_id, 2, &job, &[0u8; 8], share);
    let g = share_reply(&mut sc, w);
    r.check("M-SSE-7", is_error(&g), format!("SubmitSharesExtended on the standard channel refused: {}", describe(&g)), format!("SubmitSharesExtended on the standard channel got {}", describe(&g)));
    submit(&mut sc, true, so.channel_id, 3, &job, &[], share);
    let g = share_reply(&mut sc, w);
    let ok = matches!(g, Got::Msg(MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS, _, _));
    r.check("M-SSS-1", ok, "valid share accepted".into(), format!("valid share got {}", describe(&g)));
    let rolled = share.0 & super::VERSION_ROLLING_MASK != job.version & super::VERSION_ROLLING_MASK;
    r.check("M-NMJ-5", ok && rolled, format!("accepted with rolled version {:#x} (job {:#x})", share.0, job.version), format!("share with rolled version {:#x}: {}", share.0, describe(&g)));
}

pub fn run(addr: &str, authority: &str) -> i32 {
    let mut w = Watch::default();
    let mut r = Report { rows: Vec::new() };
    println!("Mining Protocol Server scenarios from stratum-mining/interoperability-tests-sv2 COVERAGE.md");
    setup_scenarios(addr, authority, &mut w, &mut r);
    channel_scenarios(addr, authority, &mut w, &mut r);
    share_scenarios(addr, authority, &mut w, &mut r);

    // the checks applied to every frame of the run
    let n = w.frames;
    r.check("GEN-1", w.gen1.is_empty(), format!("channel bit right on all {n} frames"), w.gen1.join("; "));
    if w.errors_seen == 0 {
        r.add("GEN-3", Outcome::NotExercised("no error message seen".into()));
    } else {
        r.check("GEN-3", w.gen3.is_empty(), format!("{} error codes, all printable ASCII", w.errors_seen), w.gen3.join("; "));
    }
    r.check("GEN-4", w.gen4.is_empty(), format!("every channel message on {n} frames names a channel the connection opened"), w.gen4.join("; "));

    let count = |f: fn(&Outcome) -> bool| r.rows.iter().filter(|(_, o)| f(o)).count();
    let pass = count(|o| matches!(o, Outcome::Pass(_)));
    let fail = count(|o| matches!(o, Outcome::Fail(_)));
    let skip = count(|o| matches!(o, Outcome::NotExercised(_)));
    println!("conformance: {pass} passed, {fail} failed, {skip} not exercised");
    if fail > 0 {
        1
    } else {
        0
    }
}
