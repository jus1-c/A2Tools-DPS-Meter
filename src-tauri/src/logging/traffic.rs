//! Capture-all traffic log: every captured packet, and every game frame
//! decoded from it, as JSON Lines.
//!
//! Raw packets are written before any of the dispatcher's gates (game
//! window, port lock, combat signature, TLS, device), so a flow the meter
//! does not recognise is still recorded as hex. Frames reassembled from a
//! flow are classified with `capture::packet_view`: known records become
//! their fields, unknown records stay hex.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::capture::captured_payload::{CapturedPayload, Transport};
use crate::capture::packet_accumulator::PacketAccumulator;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Roll a traffic log over past this size.
const MAX_TRAFFIC_FILE_SIZE: u64 = 32 * 1024 * 1024;
/// How many traffic logs to keep.
const KEEP_TRAFFIC_FILES: usize = 10;
/// Flows kept for framing. Beyond this the oldest is dropped.
const MAX_TAP_FLOWS: usize = 512;

static ENABLED: AtomicBool = AtomicBool::new(false);
/// A capture copy keeps every traffic file: the first boss pulls must not
/// disappear when later sessions roll over.
static KEEP_ALL: AtomicBool = AtomicBool::new(false);
static LOGGER: Mutex<Option<TrafficFile>> = Mutex::new(None);

struct TrafficFile {
    writer: std::io::BufWriter<std::fs::File>,
    path: PathBuf,
    bytes_written: u64,
    log_dir: PathBuf,
}

fn open_traffic_file(log_dir: &Path) -> Option<(std::io::BufWriter<std::fs::File>, PathBuf)> {
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    let mut path = log_dir.join(format!("traffic_{stamp}.jsonl"));
    let mut nth = 1;
    while path.exists() && nth < 100 {
        path = log_dir.join(format!("traffic_{stamp}_{nth}.jsonl"));
        nth += 1;
    }
    let file = crate::platform::atomic_file::private(
        std::fs::OpenOptions::new().create(true).write(true).truncate(true),
    )
    .open(&path)
    .ok()?;
    Some((std::io::BufWriter::new(file), path))
}

fn prune_traffic_files(log_dir: &Path, keep: usize) {
    if KEEP_ALL.load(Ordering::Relaxed) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(log_dir) else { return };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("traffic_") && n.ends_with(".jsonl"))
        })
        .collect();
    if files.len() <= keep {
        return;
    }
    files.sort();
    let doomed = files.len() - keep;
    for path in files.into_iter().take(doomed) {
        let _ = std::fs::remove_file(path);
    }
}

/// Keep every traffic file, rather than the newest `KEEP_TRAFFIC_FILES`.
/// A portable capture copy turns this on at start.
pub fn set_keep_all(keep: bool) {
    KEEP_ALL.store(keep, Ordering::SeqCst);
}

/// Whether every capture file is kept (the portable capture copy).
pub fn keep_all() -> bool {
    KEEP_ALL.load(Ordering::Relaxed)
}

/// Start or stop the capture-all log, in `log_dir`.
pub fn set_enabled(enabled: bool, log_dir: &Path) {
    let prev = ENABLED.swap(enabled, Ordering::SeqCst);
    if enabled && !prev {
        prune_traffic_files(log_dir, KEEP_TRAFFIC_FILES.saturating_sub(1));
        if let Some((writer, path)) = open_traffic_file(log_dir) {
            tracing::info!("Capture-all traffic log started: {}", path.display());
            *LOGGER.lock() = Some(TrafficFile { writer, path, bytes_written: 0, log_dir: log_dir.to_path_buf() });
        }
    } else if !enabled && prev {
        let path = LOGGER.lock().take().map(|mut l| {
            let _ = l.writer.flush();
            l.path.display().to_string()
        });
        if let Some(path) = path {
            tracing::info!("Capture-all traffic log stopped: {path}");
        }
    }
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

fn write_line(line: &str) {
    let mut guard = LOGGER.lock();
    let Some(logger) = guard.as_mut() else { return };
    let _ = logger.writer.write_all(line.as_bytes());
    let _ = logger.writer.write_all(b"\n");
    logger.bytes_written += line.len() as u64 + 1;
    if logger.bytes_written >= MAX_TRAFFIC_FILE_SIZE {
        let log_dir = logger.log_dir.clone();
        let finished = logger.path.clone();
        prune_traffic_files(&log_dir, KEEP_TRAFFIC_FILES.saturating_sub(1));
        match open_traffic_file(&log_dir) {
            Some((writer, path)) => {
                tracing::info!("Capture-all traffic log rolled over: {} -> {}", finished.display(), path.display());
                *logger = TrafficFile { writer, path, bytes_written: 0, log_dir };
            }
            None => {
                tracing::warn!("Could not roll over capture-all traffic log; stopping it");
                ENABLED.store(false, Ordering::SeqCst);
                *guard = None;
            }
        }
    }
}

fn flow_key(cap: &CapturedPayload) -> String {
    let ip = |ip: Option<std::net::IpAddr>| ip.map(|i| i.to_string()).unwrap_or_else(|| "?".into());
    format!(
        "{} {}:{}>{}:{}",
        cap.device_name.as_deref().unwrap_or("?"),
        ip(cap.src_ip),
        cap.src_port,
        ip(cap.dst_ip),
        cap.dst_port
    )
}

/// Noise flows that are not the game: Discord voice on Cloudflare, QUIC, local
/// discovery, and loopback (a duplicate mirror of the game stream on this
/// capture).
fn unnecessary(cap: &CapturedPayload) -> bool {
    let loopback = |ip: Option<std::net::IpAddr>| ip.is_some_and(|i| i.is_loopback());
    if loopback(cap.src_ip) || loopback(cap.dst_ip) {
        return true;
    }
    if !matches!(cap.transport, Transport::Udp) {
        return false;
    }
    // Discord voice on Cloudflare. The legacy 50000-50032 range is left in:
    // it overlaps client ephemeral ports and could drop a game flow.
    let voice = |p: u16| (19294..=19344).contains(&p);
    // SSDP, mDNS, LLMNR, NetBIOS, DHCP.
    let discovery = |p: u16| matches!(p, 1900 | 5353 | 5355 | 137 | 138 | 67 | 68);
    voice(cap.src_port) || voice(cap.dst_port) || discovery(cap.src_port) || discovery(cap.dst_port)
        || cap.src_port == 443 || cap.dst_port == 443
}

/// A TLS record header at the start of a segment: encrypted traffic is not
/// game framing and must not be walked as if it were.
fn looks_like_tls(data: &[u8]) -> bool {
    data.len() >= 5 && (0x14..=0x17).contains(&data[0]) && data[1] == 0x03 && (0x01..=0x04).contains(&data[2])
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// The raw packet as one JSON line. Public for its test; the writer uses it.
pub(crate) fn packet_line(cap: &CapturedPayload) -> String {
    let src_ip = cap.src_ip.map(|i| i.to_string());
    let dst_ip = cap.dst_ip.map(|i| i.to_string());
    serde_json::json!({
        "type": "packet",
        "ts": cap.captured_at_ms,
        "device": cap.device_name,
        "proto": match cap.transport { Transport::Tcp => "tcp", Transport::Udp => "udp" },
        "srcIp": src_ip,
        "srcPort": cap.src_port,
        "dstIp": dst_ip,
        "dstPort": cap.dst_port,
        "tcpSeq": cap.tcp_seq,
        "tcpAck": cap.tcp_ack,
        "len": cap.data.len(),
        "hex": hex(&cap.data),
    })
    .to_string()
}

fn frame_line(ts: i64, flow: &str, view: serde_json::Value) -> String {
    serde_json::json!({ "type": "frame", "ts": ts, "flow": flow, "view": view }).to_string()
}

/// A per-flow reassembler for the capture-all log. One instance lives in the
/// dispatcher loop.
#[derive(Default)]
pub struct CaptureTap {
    streams: HashMap<String, (PacketAccumulator, i64)>,
    /// Flows whose first bytes are a TLS record: encrypted, kept as raw hex
    /// only, never framed into invented game packets.
    encrypted: std::collections::HashSet<String>,
}

impl CaptureTap {
    /// Record one captured packet, and any frames it completes.
    ///
    /// Every TCP flow is walked for game framing: a flow whose bytes frame
    /// produces classified frame lines, and one that does not (an HTTPS
    /// connection, say) stays as its raw packet hex alone.
    ///
    /// shortcut: TCP segments are appended in capture order, not sorted by
    /// sequence number. A capture with reordering can duplicate a frame;
    /// upgrade to `TcpOrder` when that matters.
    pub fn on_packet(&mut self, cap: &CapturedPayload) {
        if !enabled() || unnecessary(cap) {
            return;
        }
        let ts = cap.capture_time_ms().unwrap_or_else(now_ms);
        write_line(&packet_line(cap));
        if !matches!(cap.transport, Transport::Tcp) {
            return;
        }

        let flow = flow_key(cap);
        if self.encrypted.contains(&flow) {
            return;
        }
        if looks_like_tls(cap.data.as_slice()) {
            self.encrypted.insert(flow.clone());
            self.streams.remove(&flow);
            return;
        }
        if !self.streams.contains_key(&flow) {
            if self.streams.len() >= MAX_TAP_FLOWS {
                // The oldest flow goes; a half frame from it would be
                // invented, so its partial bytes are dropped rather than kept.
                if let Some(oldest) = self.streams.iter().min_by_key(|(_, (_, at))| *at).map(|(k, _)| k.clone()) {
                    self.streams.remove(&oldest);
                }
            }
            self.streams.insert(flow.clone(), (PacketAccumulator::new(), ts));
        }
        let entry = self.streams.get_mut(&flow).expect("inserted above");
        entry.0.append(&cap.data);
        entry.1 = ts;

        let snapshot = entry.0.snapshot().to_vec();
        let (consumed, frames) = crate::capture::packet_view::classify_frames(&snapshot);
        for view in frames {
            write_line(&frame_line(ts, &flow, view));
        }
        entry.0.discard_bytes(consumed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn cap() -> CapturedPayload {
        CapturedPayload {
            src_port: 50000,
            dst_port: 13328,
            data: vec![0x0a, 0x35, 0x38, 0x97, 0x16, 0, 0],
            device_name: Some("eth0".into()),
            captured_at_ms: 1_790_000_000_000,
            src_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2))),
            dst_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 3))),
            tcp_seq: 7,
            tcp_ack: 9,
            transport: Transport::Tcp,
        }
    }

    #[test]
    fn a_packet_line_keeps_the_flow_and_every_byte() {
        let line = packet_line(&cap());
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["type"], "packet");
        assert_eq!(v["proto"], "tcp");
        assert_eq!(v["srcPort"], 50000);
        assert_eq!(v["dstPort"], 13328);
        assert_eq!(v["hex"], "0A353897160000");
    }

    #[test]
    fn a_tap_writes_the_packet_and_its_classified_frame() {
        let _turn = SERIAL.lock().unwrap();
        let dir = std::env::temp_dir().join("a2tools-traffic-test-tap");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        set_enabled(true, &dir);
        let mut tap = CaptureTap::default();
        tap.on_packet(&cap());
        set_enabled(false, &dir);
        let text = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
            .collect::<String>();
        assert!(text.contains("\"type\":\"packet\""), "{text}");
        assert!(text.contains("\"type\":\"frame\""), "{text}");
        assert!(text.contains("\"category\":\"target\""), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn noise_flows_are_not_recorded() {
        let _turn = SERIAL.lock().unwrap();
        let dir = std::env::temp_dir().join("a2tools-traffic-test-noise");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        set_enabled(true, &dir);
        let mut tap = CaptureTap::default();
        fn send(tap: &mut CaptureTap, proto: Transport, dst_port: u16, data: Vec<u8>) {
            let mut c = cap();
            c.transport = proto;
            c.dst_port = dst_port;
            c.data = data;
            tap.on_packet(&c);
        }
        send(&mut tap, Transport::Udp, 19322, vec![0xDE, 0xAD]);
        send(&mut tap, Transport::Udp, 443, vec![0xBE, 0xEF]);
        send(&mut tap, Transport::Udp, 1900, vec![0xCA, 0xFE]);
        let mut local = cap();
        local.src_ip = Some("127.0.0.1".parse().unwrap());
        local.dst_ip = Some("127.0.0.1".parse().unwrap());
        tap.on_packet(&local);
        // The game server's UDP ping stays, and so does the TCP game stream.
        send(&mut tap, Transport::Udp, 9999, vec![0x01, 0x02]);
        tap.on_packet(&cap());
        set_enabled(false, &dir);
        let text = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
            .collect::<String>();
        assert!(text.contains("\"dstPort\":9999"), "{text}");
        assert!(text.contains("\"type\":\"frame\""), "{text}");
        assert_eq!(text.matches("\"category\":\"target\"").count(), 1, "{text}");
        for dropped in ["19322", "443", "1900", "127.0.0.1", "DEAD", "BEEF", "CAFE"] {
            assert!(!text.contains(dropped), "{dropped} leaked: {text}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_flows_are_recorded_as_packets_only() {
        let _turn = SERIAL.lock().unwrap();
        let dir = std::env::temp_dir().join("a2tools-traffic-test-tls");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        set_enabled(true, &dir);
        let mut tap = CaptureTap::default();
        let mut tls = cap();
        tls.data = vec![0x16, 0x03, 0x03, 0x00, 0x10];
        tap.on_packet(&tls);
        set_enabled(false, &dir);
        let text = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
            .collect::<String>();
        assert!(text.contains("\"type\":\"packet\""), "{text}");
        assert!(!text.contains("\"type\":\"frame\""), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keep_all_never_prunes_traffic_files() {
        let _turn = SERIAL.lock().unwrap();
        let dir = std::env::temp_dir().join("a2tools-traffic-test-keepall");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..3 {
            std::fs::write(dir.join(format!("traffic_2026010{i}_000000.jsonl")), "{}").unwrap();
        }
        set_keep_all(true);
        prune_traffic_files(&dir, 1);
        let left = std::fs::read_dir(&dir).unwrap().count();
        set_keep_all(false);
        assert_eq!(left, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_frame_line_keeps_the_classification() {
        let view = crate::capture::packet_view::classify(&cap().data);
        let line = frame_line(1, "f", view);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["type"], "frame");
        assert_eq!(v["view"]["category"], "target");
        assert_eq!(v["view"]["fields"]["target"], 2839);
    }
}
