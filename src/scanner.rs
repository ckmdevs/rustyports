// Author: ckmdevs
// Version: 1.0.0

// The scanning engines live here. There are two:
//   1. Raw SYN scanner: super fast, needs Npcap (Windows) or root (Linux/Mac)
//   2. connect() scanner: slower, but works anywhere (our backup plan)
//
// How the raw one works: we send a SYN packet to every port, kinda like
// knocking on every door in the street. Open doors answer with SYN+ACK,
// closed doors answer with RST, and some doors just stay silent.

use colored::*;
use futures::stream::{FuturesUnordered, StreamExt};
use pnet::datalink::{self, Channel::Ethernet, NetworkInterface};
use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{self, Ipv4Packet, MutableIpv4Packet};
use pnet::packet::tcp::{self, MutableTcpPacket, TcpFlags, TcpPacket};
use pnet::packet::Packet;
use pnet::util::MacAddr;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, HashSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;

// our SYN packets say they come from a random port in this range
const SRC_PORT_MIN: u16 = 40000;
const SRC_PORT_MAX: u16 = 60000;

// Cable speed: send 4096 packets, nap for 25ms, repeat. (~160k packets/sec)
const WIRED_CHUNK: usize = 4096;
const WIRED_SLEEP_MS: u64 = 25;

// Wi-Fi chokes if we go that fast, so we slow down a lot. (~25k packets/sec)
const WIRELESS_CHUNK: usize = 512;
const WIRELESS_SLEEP_MS: u64 = 20;

// One SYN packet is 54 bytes: 14 (ethernet) + 20 (ip) + 20 (tcp)
type Frame = [u8; 54];

// An IP and a port, aka "one door"
type Probe = (Ipv4Addr, u16);

pub struct ScanResults {
    pub hosts: BTreeMap<IpAddr, Vec<u16>>,
}

impl ScanResults {
    pub fn total_open_ports(&self) -> usize {
        let mut total = 0;
        for ports in self.hosts.values() {
            total += ports.len();
        }
        total
    }
}

pub struct Scanner {
    concurrency: usize,
    timeout: Duration,
    retries: u8,
}

impl Scanner {
    pub fn new(concurrency: usize, timeout: Duration, retries: u8) -> Self {
        Self {
            concurrency,
            timeout,
            retries,
        }
    }

    pub async fn run(&self, targets: &[IpAddr], ports: RangeInclusive<u16>) -> ScanResults {
        let mut hosts: BTreeMap<IpAddr, Vec<u16>> = BTreeMap::new();

        let mut syn_targets: Vec<Ipv4Addr> = Vec::new();
        let mut connect_targets: Vec<IpAddr> = Vec::new();

        // Normal IPv4 gets the fast scanner. Everything else (loopback, IPv6)
        // gets the connect() scanner.
        for &ip in targets {
            match ip {
                IpAddr::V4(v4) if !v4.is_loopback() => syn_targets.push(v4),
                other => connect_targets.push(other),
            }
        }

        if !syn_targets.is_empty() {
            let ports_for_sweep = ports.clone();
            let targets_for_sweep = syn_targets.clone();
            let drain_wait = self.timeout.max(Duration::from_millis(250));
            let retries = self.retries;

            // the raw sweep blocks the thread, so it gets its own thread
            let sweep = tokio::task::spawn_blocking(move || {
                run_raw_syn_sweep(&targets_for_sweep, ports_for_sweep, drain_wait, retries)
            })
            .await
            .unwrap_or(Err("Task panicked".to_string()));

            match sweep {
                Ok(found) => {
                    for (ip, mut open_ports) in found {
                        open_ports.sort_unstable();
                        hosts.insert(IpAddr::V4(ip), open_ports);
                    }
                }
                Err(reason) => {
                    // raw scanner broke, so these targets go to the backup plan
                    println!(
                        "{} Raw SYN unavailable ({}), falling back to async connect",
                        "[!]".yellow().bold(),
                        reason
                    );
                    for v4 in syn_targets {
                        connect_targets.push(IpAddr::V4(v4));
                    }
                }
            }
        }

        if !connect_targets.is_empty() {
            let found = self.run_async_connect(&connect_targets, ports).await;
            for (ip, open_ports) in found {
                hosts.insert(ip, open_ports);
            }
        }

        ScanResults { hosts }
    }

    // The backup scanner: just try to connect() to every port.
    // At most `concurrency` connections are in flight at once.
    async fn run_async_connect(
        &self,
        targets: &[IpAddr],
        ports: RangeInclusive<u16>,
    ) -> BTreeMap<IpAddr, Vec<u16>> {
        let mut hosts: BTreeMap<IpAddr, Vec<u16>> = BTreeMap::new();

        // With lots of targets, first check who is even awake.
        // With one target we just scan it.
        let mut live_targets: Vec<IpAddr> = Vec::new();
        if targets.len() > 1 {
            let mut checks = FuturesUnordered::new();
            for &ip in targets {
                checks.push(async move {
                    if is_host_alive(ip, self.timeout).await {
                        Some(ip)
                    } else {
                        None
                    }
                });
            }
            while let Some(res) = checks.next().await {
                if let Some(ip) = res {
                    live_targets.push(ip);
                }
            }
        } else {
            live_targets = targets.to_vec();
        }

        for &ip in &live_targets {
            hosts.insert(ip, Vec::new());
        }
        if live_targets.is_empty() {
            return hosts;
        }

        // shuffle the ports so we don't hammer them in order
        let mut port_list: Vec<u16> = ports.collect();
        fastrand::shuffle(&mut port_list);

        // lazy list of every (ip, port) pair, made on the fly so it doesn't eat RAM
        let mut work = live_targets
            .iter()
            .flat_map(|&ip| port_list.iter().map(move |&port| SocketAddr::new(ip, port)));

        // fill the "in flight" pool first
        let mut in_flight = FuturesUnordered::new();
        for _ in 0..self.concurrency {
            match work.next() {
                Some(addr) => in_flight.push(self.probe_with_retries(addr)),
                None => break,
            }
        }

        // every time one finishes, start the next one
        while let Some(result) = in_flight.next().await {
            if let Some(open_addr) = result {
                if let Some(list) = hosts.get_mut(&open_addr.ip()) {
                    list.push(open_addr.port());
                }
            }
            if let Some(next_addr) = work.next() {
                in_flight.push(self.probe_with_retries(next_addr));
            }
        }

        for list in hosts.values_mut() {
            list.sort_unstable();
        }
        hosts
    }

    // Try a port, and retry only if it timed out.
    // "Connection refused" is a real answer, so no retry for that.
    async fn probe_with_retries(&self, addr: SocketAddr) -> Option<SocketAddr> {
        let attempts = self.retries.saturating_add(1);
        for _ in 0..attempts {
            match probe_fast(addr, self.timeout).await {
                ProbeOutcome::Open => return Some(addr),
                ProbeOutcome::Closed => return None,
                ProbeOutcome::Timeout => {} // try again
            }
        }
        None
    }
}

// Windows only. Npcap can take a whole pile of packets in one call,
// which is way faster than sending them one by one.
#[cfg(windows)]
mod npcap_batch {
    use super::Frame;
    use std::ffi::{c_char, c_int, c_uint, c_void, CString};
    use std::thread;
    use std::time::Duration;

    // these structs have to match what Npcap expects, don't rename stuff here!
    #[repr(C)]
    struct PcapSendQueue {
        maxlen: c_uint,
        len: c_uint,
        buffer: *mut c_char,
    }

    #[repr(C)]
    struct TimeVal {
        tv_sec: i32,
        tv_usec: i32,
    }

    #[repr(C)]
    struct PcapPktHdr {
        ts: TimeVal,
        caplen: u32,
        len: u32,
    }

    #[link(name = "wpcap")]
    extern "C" {
        fn pcap_open_live(
            device: *const c_char,
            snaplen: c_int,
            promisc: c_int,
            to_ms: c_int,
            errbuf: *mut c_char,
        ) -> *mut c_void;
        fn pcap_close(p: *mut c_void);
        fn pcap_sendqueue_alloc(memsize: c_uint) -> *mut PcapSendQueue;
        fn pcap_sendqueue_queue(
            queue: *mut PcapSendQueue,
            pkt_header: *const PcapPktHdr,
            pkt_data: *const u8,
        ) -> c_int;
        fn pcap_sendqueue_transmit(
            p: *mut c_void,
            queue: *mut PcapSendQueue,
            sync: c_int,
        ) -> c_uint;
        fn pcap_sendqueue_destroy(queue: *mut PcapSendQueue);
    }

    // Sends frames in bursts of `chunk_size` and naps `sleep_ms` between bursts.
    // Returns false if Npcap wouldn't open, then the caller does it the slow way.
    pub fn send_frames_batched(
        iface_name: &str,
        frames: &[Frame],
        chunk_size: usize,
        sleep_ms: u64,
    ) -> bool {
        let c_dev = match CString::new(iface_name) {
            Ok(c) => c,
            Err(_) => return false,
        };
        let mut errbuf = [0 as c_char; 256];

        // unsafe because we're talking to a C library. Be gentle. :)
        unsafe {
            let handle = pcap_open_live(c_dev.as_ptr(), 65536, 0, 1, errbuf.as_mut_ptr());
            if handle.is_null() {
                return false;
            }

            // each packet needs 54 bytes + 16 byte header, 80 is a safe round number
            let queue = pcap_sendqueue_alloc((chunk_size * 80) as u32);
            if queue.is_null() {
                pcap_close(handle);
                return false;
            }

            let hdr = PcapPktHdr {
                ts: TimeVal {
                    tv_sec: 0,
                    tv_usec: 0,
                },
                caplen: 54,
                len: 54,
            };

            let mut queued = 0usize;
            for frame in frames {
                // queue full? send what we have and try again
                if pcap_sendqueue_queue(queue, &hdr, frame.as_ptr()) != 0 {
                    pcap_sendqueue_transmit(handle, queue, 0);
                    (*queue).len = 0;
                    let _ = pcap_sendqueue_queue(queue, &hdr, frame.as_ptr());
                }
                queued += 1;

                if queued >= chunk_size {
                    pcap_sendqueue_transmit(handle, queue, 0);
                    (*queue).len = 0;
                    queued = 0;
                    thread::sleep(Duration::from_millis(sleep_ms)); // nap time
                }
            }

            // leftovers
            if queued > 0 {
                pcap_sendqueue_transmit(handle, queue, 0);
            }

            pcap_sendqueue_destroy(queue);
            pcap_close(handle);
            true
        }
    }
}

// How fast we send: `chunk` packets, then sleep `sleep_ms`.
#[derive(Clone, Copy)]
struct Pace {
    chunk: usize,
    sleep_ms: u64,
}

// Reads a number from an environment variable. Missing or broken? Use the default.
fn env_num(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(text) => match text.parse::<u64>() {
            Ok(n) if n > 0 => n,
            _ => default,
        },
        Err(_) => default,
    }
}

// Is this adapter Wi-Fi? We guess from its name.
// Windows says "Wi-Fi"/"Wireless" in the description, Linux calls it wlan0 or wlp3s0.
fn is_wireless(iface: &NetworkInterface) -> bool {
    let description = iface.description.to_lowercase();
    let name = iface.name.to_lowercase();

    description.contains("wi-fi")
        || description.contains("wifi")
        || description.contains("wireless")
        || description.contains("802.11")
        || description.contains("wlan")
        || name.starts_with("wl")
}

// Picks the send speed. You can override it with the environment variables
// RUSTYPORTS_CHUNK and RUSTYPORTS_SLEEP_MS.
fn choose_pace(iface: &NetworkInterface) -> Pace {
    let wireless = is_wireless(iface);

    let chunk;
    let sleep_ms;
    if wireless {
        chunk = WIRELESS_CHUNK;
        sleep_ms = WIRELESS_SLEEP_MS;
        if std::env::var_os("RUSTYPORTS_CHUNK").is_none() {
            println!(
                "{} Wi-Fi adapter detected, using a gentle send rate (RUSTYPORTS_CHUNK / RUSTYPORTS_SLEEP_MS to change)",
                "[*]".cyan().bold()
            );
        }
    } else {
        chunk = WIRED_CHUNK;
        sleep_ms = WIRED_SLEEP_MS;
    }

    Pace {
        chunk: env_num("RUSTYPORTS_CHUNK", chunk as u64) as usize,
        sleep_ms: env_num("RUSTYPORTS_SLEEP_MS", sleep_ms),
    }
}

// Sends a pile of frames out the network card, using the pace we picked.
fn send_frames(
    iface_name: &str,
    tx: &mut Box<dyn datalink::DataLinkSender>,
    frames: &[Frame],
    pace: Pace,
) {
    #[cfg(windows)]
    {
        if !npcap_batch::send_frames_batched(iface_name, frames, pace.chunk, pace.sleep_ms) {
            // Npcap queue didn't work, so send one by one (slower, but it works)
            for (i, frame) in frames.iter().enumerate() {
                let _ = tx.send_to(frame, None);
                if (i + 1) % pace.chunk.max(1) == 0 {
                    thread::sleep(Duration::from_millis(pace.sleep_ms));
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = iface_name; // only Windows needs the name
        let mut idx = 0;
        while idx < frames.len() {
            let batch = (frames.len() - idx).min(pace.chunk.max(1));
            let _ = tx.build_and_send(batch, 54, &mut |pkt| {
                pkt.copy_from_slice(&frames[idx]);
                idx += 1;
            });
            thread::sleep(Duration::from_millis(pace.sleep_ms));
        }
    }
}

// The receiver thread writes down every reply it sees in here.
struct ReplyBook {
    open: Mutex<HashSet<Probe>>,     // got SYN+ACK = port is open
    answered: Mutex<HashSet<Probe>>, // got SYN+ACK or RST = somebody's home
    frames_seen: AtomicUsize,        // these 3 are just for the debug line
    target_tcp: AtomicUsize,
    rsts: AtomicUsize,
}

impl ReplyBook {
    fn new() -> ReplyBook {
        ReplyBook {
            open: Mutex::new(HashSet::new()),
            answered: Mutex::new(HashSet::new()),
            frames_seen: AtomicUsize::new(0),
            target_tcp: AtomicUsize::new(0),
            rsts: AtomicUsize::new(0),
        }
    }

    fn answered_count(&self) -> usize {
        match self.answered.lock() {
            Ok(set) => set.len(),
            Err(_) => 0,
        }
    }

    fn open_count(&self) -> usize {
        match self.open.lock() {
            Ok(set) => set.len(),
            Err(_) => 0,
        }
    }
}

// Starts the thread that listens for replies.
// Must start BEFORE we send anything or we miss the first replies. Oops.
fn spawn_receiver(
    mut rx: Box<dyn datalink::DataLinkReceiver>,
    targets: HashSet<Ipv4Addr>,
    done: Arc<AtomicBool>,
    book: Arc<ReplyBook>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while !done.load(Ordering::Acquire) {
            match rx.next() {
                Ok(frame) => {
                    book.frames_seen.fetch_add(1, Ordering::Relaxed);
                    record_reply(frame, &targets, &book);
                }
                Err(_) => {} // just a read timeout, loop again
            }
        }
    })
}

// Looks at one packet. If it's a reply to one of our SYNs, write it down.
fn record_reply(frame: &[u8], targets: &HashSet<Ipv4Addr>, book: &ReplyBook) {
    let eth = match EthernetPacket::new(frame) {
        Some(e) => e,
        None => return,
    };
    if eth.get_ethertype() != EtherTypes::Ipv4 {
        return;
    }

    let ip = match Ipv4Packet::new(eth.payload()) {
        Some(p) => p,
        None => return,
    };
    if ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
        return;
    }

    // not from a host we're scanning? ignore it
    let remote_ip = ip.get_source();
    if !targets.contains(&remote_ip) {
        return;
    }

    let tcp_pkt = match TcpPacket::new(ip.payload()) {
        Some(t) => t,
        None => return,
    };

    book.target_tcp.fetch_add(1, Ordering::Relaxed);

    let flags = tcp_pkt.get_flags();
    let is_rst = (flags & TcpFlags::RST) != 0;
    let is_syn_ack = (flags & TcpFlags::SYN) != 0 && (flags & TcpFlags::ACK) != 0;
    if is_rst {
        book.rsts.fetch_add(1, Ordering::Relaxed);
    }

    // if it wasn't sent to one of our fake source ports, it isn't a reply to us
    let our_port = tcp_pkt.get_destination();
    if our_port < SRC_PORT_MIN || our_port > SRC_PORT_MAX {
        return;
    }

    let probe: Probe = (remote_ip, tcp_pkt.get_source());

    if is_syn_ack {
        if let Ok(mut open) = book.open.lock() {
            open.insert(probe);
        }
    }
    if is_syn_ack || is_rst {
        if let Ok(mut answered) = book.answered.lock() {
            answered.insert(probe);
        }
    }
}

// Builds one SYN packet for every door in the list.
fn build_frames(
    probes: &[Probe],
    src_mac: MacAddr,
    dst_mac: MacAddr,
    src_ip: Ipv4Addr,
) -> Vec<Frame> {
    let mut frames: Vec<Frame> = Vec::with_capacity(probes.len());

    for &(dst_ip, dst_port) in probes {
        let src_port = fastrand::u16(SRC_PORT_MIN..=SRC_PORT_MAX);
        let mut buf: Frame = [0u8; 54];
        build_syn_frame(&mut buf, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port);
        frames.push(buf);
    }

    frames
}

// The raw SYN scan itself.
//
// Round 1 knocks on every door. Then doors that stayed silent get knocked on
// again, because packets get lost sometimes. We stop retrying early when:
//   - almost every door answered (nothing is getting lost), or
//   - a retry round found nothing new (more retries won't help)
//
// Set RUSTYPORTS_DEBUG=1 to see some extra numbers.
fn run_raw_syn_sweep(
    targets: &[Ipv4Addr],
    ports: RangeInclusive<u16>,
    drain_wait: Duration,
    retries: u8,
) -> Result<BTreeMap<Ipv4Addr, Vec<u16>>, String> {
    let first_target = match targets.first() {
        Some(ip) => *ip,
        None => return Err("No targets".to_string()),
    };

    let (iface, src_ip) = find_outbound_interface(first_target)?;
    let src_mac = match iface.mac {
        Some(mac) => mac,
        None => return Err("Interface has no MAC address".to_string()),
    };

    // who do we hand the packets to? the gateway (router) or the target itself
    let dst_mac = match resolve_gateway_mac(&iface, src_ip, first_target) {
        Some(mac) => mac,
        None => {
            println!(
                "{} Couldn't resolve the gateway MAC, using broadcast (hosts outside the LAN will probably fail)",
                "[!]".yellow().bold()
            );
            MacAddr::broadcast()
        }
    };

    let mut cfg = datalink::Config::default();
    cfg.write_buffer_size = 4 * 1024 * 1024;
    cfg.read_buffer_size = 32 * 1024 * 1024; // big, so replies don't get dropped
    cfg.read_timeout = Some(Duration::from_millis(20));

    let (mut tx, rx) = match datalink::channel(&iface, cfg) {
        Ok(Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => return Err("Unsupported datalink channel type".to_string()),
        Err(e) => return Err(format!("datalink::channel failed on {}: {}", iface.name, e)),
    };

    println!(
        "{} Raw SYN engine active on {} ({}) -> MAC {}",
        "[*]".cyan().bold(),
        iface.description.dimmed(),
        src_ip,
        dst_mac
    );

    // start listening before we send anything
    let mut target_set: HashSet<Ipv4Addr> = HashSet::new();
    for &ip in targets {
        target_set.insert(ip);
    }
    let done = Arc::new(AtomicBool::new(false));
    let book = Arc::new(ReplyBook::new());
    let receiver = spawn_receiver(rx, target_set, Arc::clone(&done), Arc::clone(&book));

    // give the listener a moment to wake up
    thread::sleep(Duration::from_millis(5));

    // make the list of every door (ip + port) and shuffle it
    let all_ports: Vec<u16> = ports.collect();
    let mut pending: Vec<Probe> = Vec::with_capacity(targets.len() * all_ports.len());
    for &ip in targets {
        for &port in &all_ports {
            pending.push((ip, port));
        }
    }
    fastrand::shuffle(&mut pending);

    let pace = choose_pace(&iface);

    // always at least 1 retry round, never more than 3
    let mut extra_rounds = retries;
    if extra_rounds < 1 {
        extra_rounds = 1;
    }
    if extra_rounds > 3 {
        extra_rounds = 3;
    }
    let max_rounds = 1 + extra_rounds as usize;

    let total_probes = pending.len();
    let mut sent_total = 0usize;
    let mut round_sizes: Vec<usize> = Vec::new();
    let mut recovered_by_retry = 0usize;

    for round in 0..max_rounds {
        if pending.is_empty() {
            break;
        }

        let answered_before = book.answered_count();

        let frames = build_frames(&pending, src_mac, dst_mac, src_ip);
        sent_total += frames.len();
        round_sizes.push(frames.len());
        send_frames(&iface.name, &mut tx, &frames, pace);

        // wait a bit so slow replies can still show up
        thread::sleep(drain_wait);

        let answered_now = book.answered_count();
        let new_answers = answered_now.saturating_sub(answered_before);
        if round > 0 {
            recovered_by_retry += new_answers;
        }

        if round + 1 >= max_rounds {
            break; // that was the last round
        }

        if round == 0 {
            // 98% answered? then nothing is getting lost, we're done
            if answered_now as f64 >= total_probes as f64 * 0.98 {
                break;
            }
        } else if new_answers == 0 {
            // this retry found nothing new, so another one won't either
            break;
        }

        // only the silent doors go into the next round
        if let Ok(answered) = book.answered.lock() {
            pending.retain(|probe| !answered.contains(probe));
        }
    }

    // tell the receiver to stop and wait for it
    done.store(true, Ordering::Release);
    let _ = receiver.join();

    if recovered_by_retry > 0 {
        println!(
            "{} Retries recovered {} more answer(s), so replies were slow or getting dropped. A lower send rate (RUSTYPORTS_CHUNK / RUSTYPORTS_SLEEP_MS) may be more accurate.",
            "[!]".yellow().bold(),
            recovered_by_retry
        );
    }

    if std::env::var_os("RUSTYPORTS_DEBUG").is_some() {
        println!(
            "[dbg] sent: {} (per round: {:?}) | frames captured: {} | TCP from target: {} | RSTs: {} | open: {}",
            sent_total,
            round_sizes,
            book.frames_seen.load(Ordering::Relaxed),
            book.target_tcp.load(Ordering::Relaxed),
            book.rsts.load(Ordering::Relaxed),
            book.open_count()
        );
    }

    // put the open ports into a nice map: ip -> [ports]
    let mut result: BTreeMap<Ipv4Addr, Vec<u16>> = BTreeMap::new();
    for &ip in targets {
        result.insert(ip, Vec::new());
    }
    if let Ok(open) = book.open.lock() {
        for &(ip, port) in open.iter() {
            if let Some(list) = result.get_mut(&ip) {
                list.push(port);
            }
        }
    }

    Ok(result)
}

// Is this a real network card? (not loopback, has a real MAC address)
fn looks_real(iface: &NetworkInterface) -> bool {
    if iface.is_loopback() {
        return false;
    }
    match iface.mac {
        Some(mac) => mac != MacAddr::zero(),
        None => false,
    }
}

// Finds which network card we use to reach the target, and our IP on it.
fn find_outbound_interface(target: Ipv4Addr) -> Result<(NetworkInterface, Ipv4Addr), String> {
    // Trick: "connecting" a UDP socket sends nothing, but the OS has to pick a
    // route, and then we can ask which local IP it picked. Neat.
    let probe = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => return Err(format!("UDP bind failed: {}", e)),
    };
    if let Err(e) = probe.connect(SocketAddr::new(IpAddr::V4(target), 80)) {
        return Err(format!("Route probe failed: {}", e));
    }
    let local_addr = match probe.local_addr() {
        Ok(a) => a,
        Err(e) => return Err(e.to_string()),
    };
    let local_ip = match local_addr.ip() {
        IpAddr::V4(v4) => v4,
        _ => return Err("Outbound route is not IPv4".to_string()),
    };

    let interfaces = datalink::interfaces();
    if interfaces.is_empty() {
        return Err(
            "No Npcap interfaces found (reinstall Npcap with WinPcap API-compatible Mode checked)"
                .to_string(),
        );
    }

    // best case: the card that actually owns our IP
    for iface in &interfaces {
        if !looks_real(iface) {
            continue;
        }
        for ip_net in &iface.ips {
            if let IpAddr::V4(v4) = ip_net.ip() {
                if v4 == local_ip {
                    return Ok((iface.clone(), local_ip));
                }
            }
        }
    }

    // otherwise just grab the first real-looking card
    for iface in &interfaces {
        if looks_real(iface) {
            return Ok((iface.clone(), local_ip));
        }
    }

    Err(format!("No valid adapter matched local IP {}", local_ip))
}

// Asks the network "who has this IP?" (ARP) to find the MAC address to send to.
// Target on our own network? Ask for the target. Otherwise ask for the router.
// Returns None if nobody answers.
fn resolve_gateway_mac(
    iface: &NetworkInterface,
    src_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
) -> Option<MacAddr> {
    let mut is_local = false;
    for net in &iface.ips {
        if let pnet::ipnetwork::IpNetwork::V4(v4) = net {
            if v4.contains(target_ip) {
                is_local = true;
            }
        }
    }

    let arp_target = if is_local {
        target_ip
    } else {
        // ask the OS where the router is (guessing x.x.x.1 breaks on some routers)
        match default_net::get_default_gateway() {
            Ok(gw) => match gw.ip_addr {
                IpAddr::V4(v4) => v4,
                _ => return None,
            },
            Err(_) => return None,
        }
    };

    let src_mac = iface.mac?;

    // short read timeout so the loop below can't get stuck waiting
    let mut cfg = datalink::Config::default();
    cfg.read_timeout = Some(Duration::from_millis(20));

    let (mut tx, mut rx) = match datalink::channel(iface, cfg) {
        Ok(Ethernet(tx, rx)) => (tx, rx),
        _ => return None,
    };

    // build the ARP request: 14 bytes ethernet + 28 bytes ARP = 42
    let mut buf = [0u8; 42];
    {
        let mut eth = MutableEthernetPacket::new(&mut buf[0..14])?;
        eth.set_destination(MacAddr::broadcast()); // shout to everyone
        eth.set_source(src_mac);
        eth.set_ethertype(EtherTypes::Arp);

        let mut arp = MutableArpPacket::new(&mut buf[14..42])?;
        arp.set_hardware_type(ArpHardwareTypes::Ethernet);
        arp.set_protocol_type(EtherTypes::Ipv4);
        arp.set_hw_addr_len(6);
        arp.set_proto_addr_len(4);
        arp.set_operation(ArpOperations::Request);
        arp.set_sender_hw_addr(src_mac);
        arp.set_sender_proto_addr(src_ip);
        arp.set_target_hw_addr(MacAddr::zero());
        arp.set_target_proto_addr(arp_target);
    }

    // Ask up to 3 times (170ms each). Windows can be slow on the first ARP.
    for _ in 0..3 {
        let _ = tx.send_to(&buf, None);
        let started = Instant::now();

        while started.elapsed() < Duration::from_millis(170) {
            let frame = match rx.next() {
                Ok(f) => f,
                Err(_) => continue,
            };
            let eth = match EthernetPacket::new(frame) {
                Some(e) => e,
                None => continue,
            };
            if eth.get_ethertype() != EtherTypes::Arp {
                continue;
            }
            let arp = match ArpPacket::new(eth.payload()) {
                Some(a) => a,
                None => continue,
            };
            if arp.get_operation() == ArpOperations::Reply
                && arp.get_sender_proto_addr() == arp_target
            {
                return Some(arp.get_sender_hw_addr()); // got it!
            }
        }
    }

    None
}

// Fills `buf` with a full SYN packet: ethernet header, IP header, TCP header.
// This is the "hand-made packet" part. Checksums included. :)
#[inline]
fn build_syn_frame(
    buf: &mut Frame,
    src_mac: MacAddr,
    dst_mac: MacAddr,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) {
    // ethernet header: bytes 0 to 14
    {
        let mut eth = MutableEthernetPacket::new(&mut buf[0..14]).unwrap();
        eth.set_destination(dst_mac);
        eth.set_source(src_mac);
        eth.set_ethertype(EtherTypes::Ipv4);
    }

    // IP header: bytes 14 to 34
    {
        let mut ip = MutableIpv4Packet::new(&mut buf[14..34]).unwrap();
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length(40);
        ip.set_identification(fastrand::u16(..));
        ip.set_flags(2); // don't fragment
        ip.set_ttl(64);
        ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ip.set_source(src_ip);
        ip.set_destination(dst_ip);
        let csum = ipv4::checksum(&ip.to_immutable());
        ip.set_checksum(csum);
    }

    // TCP header: bytes 34 to 54
    {
        let mut tcp = MutableTcpPacket::new(&mut buf[34..54]).unwrap();
        tcp.set_source(src_port);
        tcp.set_destination(dst_port);
        tcp.set_sequence(fastrand::u32(..));
        tcp.set_acknowledgement(0);
        tcp.set_data_offset(5);
        tcp.set_flags(TcpFlags::SYN);
        tcp.set_window(64240);
        tcp.set_urgent_ptr(0);
        let csum = tcp::ipv4_checksum(&tcp.to_immutable(), &src_ip, &dst_ip);
        tcp.set_checksum(csum);
    }
}

// ---- connect() scanner helpers below ----

enum ProbeOutcome {
    Open,    // connected
    Closed,  // got refused
    Timeout, // no answer
}

// Quick "is anyone home?" check: try a few popular ports.
// Connecting OR getting refused both mean the host is up.
async fn is_host_alive(ip: IpAddr, base_timeout: Duration) -> bool {
    let probe_ports = [80u16, 443, 445, 22];
    let check_timeout = base_timeout.max(Duration::from_millis(25));

    let mut checks = FuturesUnordered::new();
    for port in probe_ports {
        let addr = SocketAddr::new(ip, port);
        checks.push(async move {
            match timeout(check_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(_)) => true,
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => true,
                _ => false,
            }
        });
    }

    while let Some(alive) = checks.next().await {
        if alive {
            return true;
        }
    }
    false
}

// One connect() try. Linger is set to zero so the socket closes right away
// instead of hanging around in TIME_WAIT forever.
#[inline]
async fn probe_fast(addr: SocketAddr, timeout_dur: Duration) -> ProbeOutcome {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    let socket = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
        Ok(s) => s,
        Err(_) => return ProbeOutcome::Timeout,
    };
    if socket.set_nonblocking(true).is_err() {
        return ProbeOutcome::Timeout;
    }
    let _ = socket.set_reuse_address(true);
    let _ = socket.set_linger(Some(Duration::ZERO));

    let tokio_sock = TcpSocket::from_std_stream(socket.into());

    match timeout(timeout_dur, tokio_sock.connect(addr)).await {
        Ok(Ok(_stream)) => ProbeOutcome::Open,
        Ok(Err(e)) => match e.kind() {
            ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => ProbeOutcome::Closed,
            _ => ProbeOutcome::Timeout,
        },
        Err(_) => ProbeOutcome::Timeout,
    }
}
