use std::ffi::{c_char, c_int, c_long, c_uint, CStr, CString};
use std::ptr;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use libloading::{Library, Symbol};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use super::captured_payload::{CapturedPayload, Transport};
use super::combat_port_detector::CombatPortDetector;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

// ===== Raw pcap FFI types =====

type PcapT = *mut std::ffi::c_void;
type PcapIfT = *mut PcapIf;

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *const c_char,
    description: *const c_char,
    addresses: *mut PcapAddr,
    flags: c_uint,
}

#[repr(C)]
struct PcapAddr {
    next: *mut PcapAddr,
    addr: *mut SockAddr,
    netmask: *mut SockAddr,
    broadaddr: *mut SockAddr,
    dstaddr: *mut SockAddr,
}

#[repr(C)]
struct SockAddr {
    sa_family: u16,
    sa_data: [u8; 14],
}

/// `struct pcap_pkthdr`. The timestamp is a C `struct timeval`, two `long`s:
/// 32-bit on Windows, 64-bit on 64-bit Linux. Declaring them `i32` (as this
/// once did) reads `caplen` from the middle of the timestamp on Linux.
#[repr(C)]
struct PcapPkthdr {
    ts_sec: c_long,
    ts_usec: c_long,
    caplen: c_uint,
    len: c_uint,
}

const PCAP_IF_LOOPBACK: c_uint = 0x00000001;

// ===== Device info =====

#[derive(Clone)]
struct DeviceInfo {
    name: String,
    description: String,
    has_addresses: bool,
    is_loopback: bool,
}

impl DeviceInfo {
    fn label(&self) -> &str {
        if self.description.is_empty() {
            &self.name
        } else {
            &self.description
        }
    }

    fn is_virtual(&self) -> bool {
        let label = self.label().to_lowercase();
        self.is_loopback
            || self.name.to_lowercase().contains("loopback")
            || label.contains("loopback")
            || label.contains("tap-windows")
            || label.contains("tap")
            || label.contains("wintun")
            || label.contains("wireguard")
    }
}

// ===== Pcap library wrapper =====

struct PcapLib {
    _lib: Library,
    findalldevs: unsafe extern "C" fn(*mut PcapIfT, *mut c_char) -> c_int,
    freealldevs: unsafe extern "C" fn(PcapIfT),
    open_live: unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> PcapT,
    close: unsafe extern "C" fn(PcapT),
    next_ex: unsafe extern "C" fn(PcapT, *mut *mut PcapPkthdr, *mut *const u8) -> c_int,
    datalink: unsafe extern "C" fn(PcapT) -> c_int,
    filter: Option<FilterFns>,
}

/// libpcap's non-blocking read call, for quiet devices.
struct FilterFns {
    setnonblock: unsafe extern "C" fn(PcapT, c_int, *mut c_char) -> c_int,
}

impl PcapLib {
    fn load() -> Result<Self, String> {
        // The first of the OS's names for the library that loads.
        crate::platform::pcap::prepare();
        let mut errors = Vec::new();
        let mut loaded = None;
        for name in crate::platform::pcap::LIBRARIES {
            // SAFETY: loading libpcap runs no initialisation we depend on not running.
            match unsafe { crate::platform::pcap::load(name) } {
                Ok(lib) => {
                    loaded = Some(lib);
                    break;
                }
                Err(e) => errors.push(format!("{name}: {e}")),
            }
        }
        let lib = loaded.ok_or_else(|| {
            format!(
                "Failed to load {}. {}\nError: {}",
                crate::platform::pcap::LIBRARIES.join(" or "),
                crate::platform::pcap::MISSING_HELP,
                errors.join("; ")
            )
        })?;

        unsafe {
            let findalldevs: Symbol<unsafe extern "C" fn(*mut PcapIfT, *mut c_char) -> c_int> =
                lib.get(b"pcap_findalldevs").map_err(|e| format!("pcap_findalldevs: {}", e))?;
            let freealldevs: Symbol<unsafe extern "C" fn(PcapIfT)> =
                lib.get(b"pcap_freealldevs").map_err(|e| format!("pcap_freealldevs: {}", e))?;
            let open_live: Symbol<
                unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> PcapT,
            > = lib.get(b"pcap_open_live").map_err(|e| format!("pcap_open_live: {}", e))?;
            let close: Symbol<unsafe extern "C" fn(PcapT)> =
                lib.get(b"pcap_close").map_err(|e| format!("pcap_close: {}", e))?;
            let next_ex: Symbol<
                unsafe extern "C" fn(PcapT, *mut *mut PcapPkthdr, *mut *const u8) -> c_int,
            > = lib.get(b"pcap_next_ex").map_err(|e| format!("pcap_next_ex: {}", e))?;
            let datalink: Symbol<unsafe extern "C" fn(PcapT) -> c_int> =
                lib.get(b"pcap_datalink").map_err(|e| format!("pcap_datalink: {}", e))?;
            let filter = (|| Some(FilterFns { setnonblock: *lib.get(b"pcap_setnonblock").ok()? }))();

            Ok(Self {
                findalldevs: *findalldevs,
                freealldevs: *freealldevs,
                open_live: *open_live,
                close: *close,
                next_ex: *next_ex,
                datalink: *datalink,
                filter,
                _lib: lib,
            })
        }
    }

    fn find_all_devs(&self) -> Result<Vec<DeviceInfo>, String> {
        let mut alldevs: PcapIfT = ptr::null_mut();
        let mut errbuf = [0u8; 256];

        let ret =
            unsafe { (self.findalldevs)(&mut alldevs, errbuf.as_mut_ptr() as *mut c_char) };

        if ret != 0 || alldevs.is_null() {
            let err = unsafe { CStr::from_ptr(errbuf.as_ptr() as *const c_char) }
                .to_string_lossy()
                .to_string();
            return Err(format!("pcap_findalldevs failed: {}", err));
        }

        let mut devices = Vec::new();
        let mut dev = alldevs;
        while !dev.is_null() {
            let d = unsafe { &*dev };
            let name = if d.name.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(d.name) }
                    .to_string_lossy()
                    .to_string()
            };
            let description = if d.description.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(d.description) }
                    .to_string_lossy()
                    .to_string()
            };
            let has_addresses = !d.addresses.is_null();
            let is_loopback = (d.flags & PCAP_IF_LOOPBACK) != 0;

            devices.push(DeviceInfo {
                name,
                description,
                has_addresses,
                is_loopback,
            });
            dev = d.next;
        }

        unsafe { (self.freealldevs)(alldevs) };
        Ok(devices)
    }

    fn open_live_handle(&self, name: &str) -> Result<PcapT, String> {
        let c_name = CString::new(name).map_err(|e| format!("Invalid device name: {}", e))?;
        let mut errbuf = [0u8; 256];

        let handle = unsafe {
            (self.open_live)(
                c_name.as_ptr(),
                65535,  // snaplen
                // Not promiscuous (only this machine's own traffic), but for
                // a mirror port's copy of another PC's.
                mirrored() as c_int,
                100,    // timeout ms
                errbuf.as_mut_ptr() as *mut c_char,
            )
        };

        if handle.is_null() {
            let err = unsafe { CStr::from_ptr(errbuf.as_ptr() as *const c_char) }
                .to_string_lossy()
                .to_string();
            return Err(format!("pcap_open_live failed: {}", err));
        }

        Ok(handle)
    }

}

/// Mirrored capture (#84): the game runs on another PC and this one reads a
/// copy of its traffic from a switch's mirror port. Every adapter is read,
/// one with no address of its own too, in promiscuous mode (the frames are
/// addressed to the game's PC), and the game counts as open with no AION2
/// window here. Settings → Connection, read at start.
static MIRRORED: AtomicBool = AtomicBool::new(false);

pub fn set_mirrored(on: bool) {
    MIRRORED.store(on, Ordering::Relaxed);
}

pub fn mirrored() -> bool {
    MIRRORED.load(Ordering::Relaxed)
}

// Safety: PcapLib function pointers are thread-safe (each thread gets its own pcap handle)
unsafe impl Send for PcapLib {}
unsafe impl Sync for PcapLib {}

/// Manages pcap device handles and captures TCP traffic from network interfaces.
/// Loads the OS's pcap library at runtime (`platform::pcap::LIBRARIES`) — no SDK
/// needed at compile time.
pub struct PcapCapturer {
    running: Arc<AtomicBool>,
    sender: mpsc::Sender<CapturedPayload>,
    shared: Arc<Shared>,
}

/// What the capture threads and the device watcher share.
struct Shared {
    /// Devices with a capture thread (or one about to start), by name. A
    /// thread takes its device out again when it ends, so a device that goes
    /// away and comes back (a VPN reconnecting) is captured again.
    active: Mutex<HashSet<String>>,
    /// Devices that could not be opened: not tried again, so the log does not
    /// repeat the failure every scan.
    failed: Mutex<HashSet<String>>,
    /// Packets lost because the parser had not taken the earlier ones yet.
    dropped: AtomicU64,
}

/// How often to look for network devices that appeared after the start: a
/// VPN or ping reducer (Mudfish's tap0, a WireGuard tunnel) connected while
/// the meter runs carries the game from then on.
const DEVICE_SCAN_MS: u64 = 15_000;

/// Without blocking reads: how long to wait after finding nothing. Packets
/// wait in the kernel meanwhile and keep their capture times (the pcap
/// header's, which ping uses); only an empty read waits, so a busy device is
/// read straight through.
const IDLE_WAIT_MS: u64 = 20;

impl PcapCapturer {
    pub fn new(sender: mpsc::Sender<CapturedPayload>, _port_detector: Arc<CombatPortDetector>) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            sender,
            shared: Arc::new(Shared {
                active: Mutex::default(),
                failed: Mutex::default(),
                dropped: AtomicU64::new(0),
            }),
        }
    }

    pub fn start(&self) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }

        let pcap = match PcapLib::load() {
            Ok(p) => Arc::new(p),
            Err(e) => {
                error!("{}", e);
                self.running.store(false, Ordering::SeqCst);
                return;
            }
        };

        let devices = match pcap.find_all_devs() {
            Ok(d) => d,
            Err(e) => {
                error!("Failed to list devices: {}", e);
                self.running.store(false, Ordering::SeqCst);
                return;
            }
        };

        // Only capture on devices that have addresses, and that this OS does not
        // rule out (Linux's catch-all "any" would duplicate every packet).
        let devices: Vec<_> = devices
            .into_iter()
            .filter(|d| (d.has_addresses || mirrored()) && !crate::platform::pcap::skip_device(&d.name))
            .collect();

        if devices.is_empty() {
            error!("No capture devices found with addresses");
            self.running.store(false, Ordering::SeqCst);
            return;
        }

        info!("Found {} capture devices", devices.len());
        for (i, dev) in devices.iter().enumerate() {
            info!(
                "  [{}] {} (loopback={}, addresses={})",
                i,
                dev.label(),
                dev.is_loopback,
                dev.has_addresses
            );
        }

        let virtual_devices: Vec<_> = devices.iter().filter(|d| d.is_virtual()).cloned().collect();
        let physical_devices: Vec<_> = devices.iter().filter(|d| !d.is_virtual()).cloned().collect();

        // Every device is claimed now, so the watcher below does not start a
        // second thread on a physical device still waiting for its delay.
        {
            let mut active = self.shared.active.lock().unwrap_or_else(|p| p.into_inner());
            active.extend(devices.iter().map(|d| d.name.clone()));
        }

        // Start virtual/loopback devices first
        for device in &virtual_devices {
            start_capture_thread(
                device.clone(),
                pcap.clone(),
                self.sender.clone(),
                self.running.clone(),
                self.shared.clone(),
            );
        }

        if virtual_devices.is_empty() {
            // No virtual devices — start physical immediately
            for device in &physical_devices {
                start_capture_thread(
                    device.clone(),
                    pcap.clone(),
                    self.sender.clone(),
                    self.running.clone(),
                    self.shared.clone(),
                );
            }
        } else {
            // Start physical after delay as fallback
            let running = self.running.clone();
            let sender = self.sender.clone();
            let pcap2 = pcap.clone();
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(1500));
                if !running.load(Ordering::SeqCst) {
                    return;
                }
                for device in &physical_devices {
                    info!("Starting capture on physical device: {}", device.label());
                    start_capture_thread(
                        device.clone(),
                        pcap2.clone(),
                        sender.clone(),
                        running.clone(),
                        shared.clone(),
                    );
                }
            });
        }

        // Devices that appear later, and lost packets.
        let running = self.running.clone();
        let sender = self.sender.clone();
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            let mut reported_drops = 0;
            while running.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(DEVICE_SCAN_MS));
                let dropped = shared.dropped.load(Ordering::Relaxed);
                if dropped > reported_drops {
                    warn!(
                        "{} packets lost in the last {} s: the parser fell behind the capture",
                        dropped - reported_drops,
                        DEVICE_SCAN_MS / 1000
                    );
                    reported_drops = dropped;
                }
                let Ok(devices) = pcap.find_all_devs() else { continue };
                for device in devices {
                    if !(device.has_addresses || mirrored()) || crate::platform::pcap::skip_device(&device.name) {
                        continue;
                    }
                    if shared.failed.lock().unwrap_or_else(|p| p.into_inner()).contains(&device.name) {
                        continue;
                    }
                    if !shared.active.lock().unwrap_or_else(|p| p.into_inner()).insert(device.name.clone()) {
                        continue;
                    }
                    info!("New capture device: {} (loopback={})", device.label(), device.is_loopback);
                    start_capture_thread(device, pcap.clone(), sender.clone(), running.clone(), shared.clone());
                }
            }
        });
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
}

/// List available capture device labels (for the settings UI dropdown).
pub fn list_device_labels() -> Result<Vec<String>, String> {
    let pcap = PcapLib::load().map_err(|e| e.to_string())?;
    let devices = pcap.find_all_devs().map_err(|e| e.to_string())?;
    Ok(devices
        .into_iter()
        .filter(|d| (d.has_addresses || mirrored()) && !crate::platform::pcap::skip_device(&d.name))
        .map(|d| d.label().to_string())
        .collect())
}

fn start_capture_thread(
    device: DeviceInfo,
    pcap: Arc<PcapLib>,
    sender: mpsc::Sender<CapturedPayload>,
    running: Arc<AtomicBool>,
    shared: Arc<Shared>,
) {
    let label = device.label().to_string();
    let dev_name = device.name.clone();

    std::thread::spawn(move || {
        let release = |failed: bool| {
            shared.active.lock().unwrap_or_else(|p| p.into_inner()).remove(&dev_name);
            if failed {
                shared.failed.lock().unwrap_or_else(|p| p.into_inner()).insert(dev_name.clone());
            }
        };
        let handle = match pcap.open_live_handle(&dev_name) {
            Ok(h) => h,
            Err(e) => {
                warn!("Failed to open capture on {}: {}", label, e);
                release(true);
                return;
            }
        };

        let link_type = unsafe { (pcap.datalink)(handle) };
        info!("Capture active on {} (link type {})", label, link_type);

        // Reads do not block forever on a quiet device: on Linux the packet
        // ring's timeout only starts once a packet arrives.
        let mut nonblocking = false;
        if let (false, Some(f)) = (crate::platform::pcap::READ_TIMES_OUT_WHEN_IDLE, &pcap.filter) {
            let mut errbuf = [0u8; 256];
            // SAFETY: a live handle and an error buffer of libpcap's size.
            nonblocking = unsafe { (f.setnonblock)(handle, 1, errbuf.as_mut_ptr() as *mut c_char) } == 0;
        }
        while running.load(Ordering::SeqCst) {

            // One packet from `h`, handed to the dispatcher: its capture time,
            // or the read's code when there was none.
            let read = |h: PcapT| -> Result<i64, c_int> {
                let mut header: *mut PcapPkthdr = ptr::null_mut();
                let mut data: *const u8 = ptr::null();
                let ret = unsafe { (pcap.next_ex)(h, &mut header, &mut data) };
                if ret != 1 {
                    return Err(ret);
                }
                let hdr = unsafe { &*header };
                let len = hdr.caplen as usize;
                // Use pcap hardware timestamp (seconds + microseconds since epoch)
                let pcap_ts_ms = (hdr.ts_sec as i64) * 1000 + (hdr.ts_usec as i64) / 1000;
                // Sanity check: if pcap timestamp looks bogus, fall back to wall clock
                let ts = if pcap_ts_ms > 1_000_000_000_000 && pcap_ts_ms < 2_000_000_000_000 {
                    pcap_ts_ms
                } else {
                    now_ms()
                };
                let frame = unsafe { std::slice::from_raw_parts(data, len) };
                if let Some(mut payload) = parse_tcp_payload(frame, link_type, &label) {
                    payload.captured_at_ms = ts;
                    if sender.try_send(payload).is_err() {
                        shared.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok(ts)
            };

            // The new handle first, without waiting; it takes over once the
            // old one has read up to its first packet, or at once on a quiet
            // port.
            let ret = read(handle);

            match ret.map_or_else(|code| code, |_| 1) {
                1 => {}
                // Nothing yet (a timeout, or nothing waiting).
                0 => {
                    if nonblocking {
                        std::thread::sleep(std::time::Duration::from_millis(IDLE_WAIT_MS));
                    }
                    continue;
                }
                -2 => break,   // EOF (savefile)
                code => {
                    warn!("Capture error on {} (ret={})", label, code);
                    break;
                }
            }
        }

        unsafe { (pcap.close)(handle) };
        info!("Capture stopped on {}", label);
        release(false);
    });
}

/// Where IP starts in a frame of pcap link type `link_type`, for IPv4 or
/// IPv6, or `None` if this frame is neither under that type. Link types are
/// libpcap's (DLT_*/LINKTYPE_*), the same on every OS.
fn link_header_len(link_type: c_int, frame: &[u8]) -> Option<usize> {
    const IPV4: u16 = 0x0800;
    const IPV6: u16 = 0x86DD;
    let be16 = |at: usize| frame.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    match link_type {
        // Ethernet, with up to two 802.1Q / 802.1ad VLAN tags (some NICs, e.g.
        // Realtek with "Priority & VLAN" on, tag every frame).
        1 => {
            let mut at = 12;
            for _ in 0..2 {
                match be16(at)? {
                    0x8100 | 0x88A8 => at += 4,
                    _ => break,
                }
            }
            matches!(be16(at)?, IPV4 | IPV6).then_some(at + 2)
        }
        // BSD loopback / Npcap loopback: 4-byte address family, AF_INET = 2
        // for IPv4, and the several AF_INET6 numbers the platforms use.
        0 => {
            let family = u32::from_le_bytes(frame.get(..4)?.try_into().ok()?);
            matches!(family, 2 | 10 | 23 | 24 | 28 | 30).then_some(4)
        }
        // Raw IP (VPN and tunnel adapters, WireGuard).
        12 | 14 | 101 | 228 => Some(0),
        // Linux "cooked" capture v1: protocol at bytes 14-15, 16-byte header.
        113 => matches!(be16(14)?, IPV4 | IPV6).then_some(16),
        // Linux "cooked" capture v2: protocol at bytes 0-1, 20-byte header.
        276 => matches!(be16(0)?, IPV4 | IPV6).then_some(20),
        _ => None,
    }
}

/// The original guess at the link layer, from the frame alone. Kept as the
/// fallback so nothing that parsed before the link type was consulted can stop
/// parsing now.
fn guess_link_header_len(frame: &[u8]) -> Option<usize> {
    if frame.len() >= 14 {
        let ether_type = u16::from_be_bytes([frame[12], frame[13]]);
        if ether_type == 0x0800 || ether_type == 0x86DD {
            Some(14) // Standard Ethernet
        } else if frame[0] == 2 && frame[1] == 0 && frame[2] == 0 && frame[3] == 0 {
            Some(4) // NULL/Loopback: AF_INET (little-endian 2) = IPv4
        } else if (frame[0] >> 4) == 4 || (frame[0] >> 4) == 6 {
            Some(0) // Raw IP
        } else {
            None
        }
    } else if (frame[0] >> 4) == 4 || (frame[0] >> 4) == 6 {
        Some(0) // Raw IP (short frame)
    } else {
        None
    }
}

/// Parse raw captured frame to extract a TCP or UDP payload, from IPv4 or
/// IPv6. The link type says where IP starts; when it does not fit, the
/// frame-only guess gets a chance.
fn parse_tcp_payload(frame: &[u8], link_type: c_int, device_name: &str) -> Option<CapturedPayload> {
    if frame.len() < 4 {
        return None;
    }
    let ip_offset = link_header_len(link_type, frame)
        .filter(|&at| frame.get(at).is_some_and(|b| matches!(b >> 4, 4 | 6)))
        .or_else(|| guess_link_header_len(frame))?;

    let ip_header = &frame[ip_offset..];
    if ip_header.len() < 20 {
        return None;
    }
    let version = ip_header[0] >> 4;
    let (src_ip, dst_ip, protocol, transport_offset, end) = match version {
        4 => {
            let ihl = usize::from(ip_header[0] & 0x0F) * 4;
            if ihl < 20 || ip_header.len() < ihl {
                return None;
            }
            let src = std::net::Ipv4Addr::new(ip_header[12], ip_header[13], ip_header[14], ip_header[15]);
            let dst = std::net::Ipv4Addr::new(ip_header[16], ip_header[17], ip_header[18], ip_header[19]);
            // The payload ends where the IP packet says it does, not at the end
            // of the frame: Ethernet pads short frames to 60 bytes, so a bare
            // ACK carries 6 padding bytes after its TCP header. Most network
            // cards pad with zeros, which the framing skips; some pad with
            // whatever was in the buffer, and those bytes landed in the game
            // stream and threw the framing off. One player's meter read 77% of
            // a boss's damage while their party member's, in the same fight,
            // read all of it (2026-10-06). A total length of 0 (segmentation
            // offload) or past the frame keeps the frame's end.
            let total_len = u16::from_be_bytes([ip_header[2], ip_header[3]]) as usize;
            let ip_end = ip_offset + total_len;
            let end = if total_len >= ihl + 8 && ip_end <= frame.len() { ip_end } else { frame.len() };
            (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst), ip_header[9], ip_offset + ihl, end)
        }
        6 => {
            if ip_header.len() < 40 {
                return None;
            }
            let src = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&ip_header[8..24]).ok()?);
            let dst = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&ip_header[24..40]).ok()?);
            let payload_len = u16::from_be_bytes([ip_header[4], ip_header[5]]) as usize;
            let ip_end = ip_offset + 40 + payload_len;
            let end = if payload_len > 0 && ip_end <= frame.len() { ip_end } else { frame.len() };
            let mut next = ip_header[6];
            let mut transport_offset = ip_offset + 40;
            // Skip the extension headers a game's TCP/UDP may sit behind.
            while matches!(next, 0 | 43 | 44 | 60) {
                let header = frame.get(transport_offset..)?;
                let len = match next {
                    44 => 8,
                    _ => (usize::from(*header.get(1)?) + 1) * 8,
                };
                transport_offset = transport_offset.checked_add(len)?;
                next = *header.first()?;
            }
            (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst), next, transport_offset, end)
        }
        _ => return None,
    };

    let header = frame.get(transport_offset..end)?;
    let mut payload_end = end;
    let (src_port, dst_port, payload_offset, tcp_seq, tcp_ack, transport) = match protocol {
        6 => {
            if header.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([header[0], header[1]]);
            let dst_port = u16::from_be_bytes([header[2], header[3]]);
            let tcp_seq = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            let tcp_ack = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
            let tcp_header_len = usize::from(header[12] >> 4) * 4;
            if tcp_header_len < 20 {
                return None;
            }
            (src_port, dst_port, transport_offset + tcp_header_len, tcp_seq, tcp_ack, Transport::Tcp)
        }
        17 => {
            if header.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([header[0], header[1]]);
            let dst_port = u16::from_be_bytes([header[2], header[3]]);
            let udp_len = u16::from_be_bytes([header[4], header[5]]) as usize;
            if udp_len >= 8 {
                payload_end = (transport_offset + udp_len).min(end);
            }
            (src_port, dst_port, transport_offset + 8, 0, 0, Transport::Udp)
        }
        _ => return None, // Not TCP or UDP
    };
    let payload = frame.get(payload_offset..payload_end)?;
    if payload.is_empty() {
        return None;
    }

    Some(CapturedPayload {
        src_port,
        dst_port,
        data: payload.to_vec(),
        device_name: Some(device_name.to_string()),
        captured_at_ms: now_ms(),
        src_ip: Some(src_ip),
        dst_ip: Some(dst_ip),
        tcp_seq,
        tcp_ack,
        transport,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IPv4 + TCP from 10.0.0.2:51000 to 193.202.112.99:13328, payload "hi".
    fn ipv4_tcp() -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 42, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 193, 202, 112, 99];
        let tcp = [0xC7, 0x38, 0x34, 0x10, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0];
        ip.extend_from_slice(&tcp);
        ip.extend_from_slice(b"hi");
        ip
    }

    fn check(link_type: c_int, header: &[u8]) {
        let frame = [header, &ipv4_tcp()].concat();
        let p = parse_tcp_payload(&frame, link_type, "dev").expect("parsed");
        assert_eq!((p.src_port, p.dst_port), (51000, 13328), "link type {link_type}");
        assert_eq!(p.dst_ip, Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(193, 202, 112, 99))));
        assert_eq!(p.data, b"hi");
        assert_eq!(p.transport, Transport::Tcp);
    }

    #[test]
    fn reads_packet_flows_on_ipv6_and_udp_too() {
        // Ethernet + IPv6 + UDP from [2001:db8::1]:51000 to [2001:db8::2]:13328.
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&[0x86, 0xDD]);
        frame.extend_from_slice(&[0x60, 0, 0, 0, 0, 10, 17, 64]);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        frame.extend_from_slice(&[0xC7, 0x38, 0x34, 0x10, 0, 10, 0, 0]);
        frame.extend_from_slice(b"hi");
        let p = parse_tcp_payload(&frame, 1, "dev").expect("parsed");
        assert_eq!(p.transport, Transport::Udp);
        assert_eq!((p.src_port, p.dst_port), (51000, 13328));
        assert_eq!(p.data, b"hi");
        assert!(matches!(p.dst_ip, Some(std::net::IpAddr::V6(_))));
    }

    #[test]
    fn reads_every_link_layer_the_meter_meets() {
        let ether = [[0u8; 12].as_slice(), &[0x08, 0x00]].concat();
        check(1, &ether); // Ethernet / Wi-Fi
        let vlan = [[0u8; 12].as_slice(), &[0x81, 0x00, 0x00, 0x05, 0x08, 0x00]].concat();
        check(1, &vlan); // Ethernet with an 802.1Q tag
        check(0, &[2, 0, 0, 0]); // Npcap / BSD loopback
        check(12, &[]); // raw IP (VPN, WireGuard)
        check(101, &[]);
        let sll = [[0u8; 14].as_slice(), &[0x08, 0x00]].concat();
        check(113, &sll); // Linux cooked v1
        let sll2 = [[0x08u8, 0x00].as_slice(), &[0u8; 18]].concat();
        check(276, &sll2); // Linux cooked v2
    }

    #[test]
    fn an_unknown_or_mismatched_link_type_still_gets_the_old_guess() {
        // Ethernet framing reported as some other link type: guessed as before.
        let ether = [[0u8; 12].as_slice(), &[0x08, 0x00]].concat();
        check(999, &ether);
        // Raw IP on a device that claims Ethernet: the exact read fails, the
        // guess finds IPv4 at 0, as it always did.
        check(1, &[]);
    }

    #[test]
    fn ethernet_padding_is_not_payload() {
        // A bare ACK (IP total length 40) padded to 60 bytes with non-zero
        // bytes, as one player's network card sends them (2026-10-06).
        let ether = [[0u8; 12].as_slice(), &[0x08, 0x00]].concat();
        let mut ack = ipv4_tcp();
        ack.truncate(40);
        ack[3] = 40;
        let frame = [ether.as_slice(), &ack, &[0xbe, 0xde, 0x00, 0x03, 0x66, 0xfd]].concat();
        assert!(parse_tcp_payload(&frame, 1, "dev").is_none());

        // Data followed by padding keeps only the data.
        let mut short = ipv4_tcp();
        short.truncate(41);
        short[3] = 41;
        let frame = [ether.as_slice(), &short, &[0xbe, 0xde, 0x00, 0x03, 0x66]].concat();
        assert_eq!(parse_tcp_payload(&frame, 1, "dev").unwrap().data, b"h");

        // A total length of 0 (segmentation offload) keeps the frame's end.
        let mut tso = ipv4_tcp();
        tso[2] = 0;
        tso[3] = 0;
        let frame = [ether.as_slice(), &tso].concat();
        assert_eq!(parse_tcp_payload(&frame, 1, "dev").unwrap().data, b"hi");
    }

    #[test]
    fn non_ipv4_frames_are_ignored() {
        let arp = [[0u8; 12].as_slice(), &[0x08, 0x06], &[0u8; 28]].concat();
        assert!(parse_tcp_payload(&arp, 1, "dev").is_none());
    }
}
