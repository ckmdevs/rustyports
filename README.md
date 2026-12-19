*Note: No longer maintained!*

<img width="1280" height="170" alt="image" src="https://github.com/user-attachments/assets/ce78c0bc-66f8-41fb-8a87-6b5c895e5a76" />

# RustyPorts 🕵️‍♂️⚙️
A high-speed Rust port prober engineered for modern pentesting

![Rust](https://shields.io)
![License](https://shields.io)
![Status](https://shields.io)

### What is RustyPorts?

RustyPorts is a high-perfomance port probing tool written in Rust, designed for only authorized
network security testing and infrastructure assessment. If you plan to not use **Rusty Ports** for 
this, please read up on the disclaimer.

Under the hood, RustyPorts builds its own SYN packets and sends them straight out of your network adapter, while a separate thread listens for the replies. Open ports answer with a **SYN+ACK**, closed ports answer with a **RST**, and ports that stay silent get probed again in case the packets got lost on the way. If the raw engine can't be used (loopback, IPv6, or no Npcap/root access) it falls back to a normal async `connect()` scan, so you always get a result. Once the sweep is done, the open ports can be passed to **Nmap** for service and version detection.

### Features

- High-Speed Port Probing (Capable of scanning all 65,536 in 2.5 seconds)
- Rust-based implemenation
- Lightweight execution
- Designed for authorized security assessments

**Raw SYN engine**
- Hand-built Ethernet/IP/TCP packets for IPv4 targets, sent in paced bursts
- Windows uses Npcap send queues for batch sending, Linux and macOS send through the datalink layer
- Resolves the real default gateway with ARP, so scanning hosts outside your LAN works

**Smart speed and accuracy**
- Detects Wi-Fi adapters and automatically sends slower, because Wi-Fi drops bursts of tiny packets
- Retries only the ports that never answered, and stops early when nothing new shows up
- Warns you when retries found extra ports, which means replies were getting dropped
- Send speed can be tuned with environment variables (see Usage)

**Targets**
- Single IPs, hostnames, CIDR blocks (`192.168.1.0/24`), comma-separated lists, or a file with one target per line
- Network and broadcast addresses are skipped automatically on CIDR blocks

**After the scan**
- Open ports are piped into Nmap (`-sV -sC` by default, change it with `--nmap-args`)
- No Nmap installed? RustyPorts grabs banners itself (first line of whatever the port says back)
- Remembers how long earlier scans took and learns a better default timeout

**Platforms**
- Windows (needs Npcap), Linux and macOS (need root for raw sockets)

### Installation

**Requirements**
- Rust 1.80 or newer
- **Windows:** [Npcap](https://npcap.com) installed with *WinPcap API-compatible mode* ticked. To build, put the Npcap SDK `.lib` files in a `lib` folder next to `Cargo.toml`
- **Linux / macOS:** run RustyPorts as root (raw sockets need it)

**Build from source**

```
git clone https://github.com/ckmdevs/RustyPorts.git
cd RustyPorts
cargo build --release
```

The binary ends up in `target/release/` (`rustyports.exe` on Windows).

### Usage

```
rustyports --target 192.168.0.1
rustyports --target 10.0.0.0/24 --start 1 --end 1024 --no-nmap
rustyports --target 192.168.0.1,192.168.0.2 --timeout-ms 300
rustyports --file targets.txt
```

**Options**

| Flag | What it does | Default |
|---|---|---|
| `-t, --target` | IP, hostname, CIDR or comma-separated list | none |
| `-f, --file` | File with one target per line (`#` lines are skipped) | none |
| `--start` | First port to scan | `1` |
| `--end` | Last port to scan | `65535` |
| `-c, --concurrency` | Max sockets in flight (connect scanner only) | `10000` |
| `--timeout-ms` | How long to wait for replies, in milliseconds | `15` |
| `--retries` | Extra passes over silent ports (raw engine always does at least 1) | `0` |
| `--no-nmap` | Skip the Nmap step | off |
| `--nmap-args` | Flags passed straight to Nmap | `-sV -sC` |

**Tuning the send speed**

RustyPorts picks a speed on its own (fast on a cable, gentle on Wi-Fi). If your target loses replies, slow it down with environment variables. In PowerShell:

```
$env:RUSTYPORTS_CHUNK=512
$env:RUSTYPORTS_SLEEP_MS=20
$env:RUSTYPORTS_DEBUG=1
```

- `RUSTYPORTS_CHUNK` is how many packets go out per burst
- `RUSTYPORTS_SLEEP_MS` is the pause between bursts
- `RUSTYPORTS_DEBUG=1` prints capture stats after the sweep

**Tips**
- Raw scanning needs admin (Windows) or root (Linux/macOS)
- A weak target or link (a laptop on Wi-Fi, a cheap router) can drop replies when you blast it with 65k packets, so a slower rate gives more accurate results
- Hosts that silently drop closed ports cost one extra pass, because a silent port and a lost reply look the same

### Licensing

RustyPorts is licensed under the **GNU General Public License v3.0.** See license details here: ![License](https://shields.io)

### Disclaimer

RustyPorts is intended for legitimate cybersecurity purposes, including authorized penetration testing, network security assessments, and educational research. Users are solely responsible for ensuring they have explicit authorization before scanning or probing any network, host, or infrastructure. Unauthorized use may violate laws and regulations in your country. The developer does not condone or encourage malicious activity, unauthorized access, or the disruption of third-party systems. RustyPorts is provided **as-is**, without warranties of any kind. The developer assumes no responsibility for misuse, damages, legal consequences, or losses resulting from the use of this software, to the extend permitted by law. 

*Use responsibly. Always obtain proper authorization!*

## Contributors 

<a href="https://github.com/ckmdevs">
  <img src="https://github.com/ckmdevs.png" width="80" alt="ckmdevs"/>
</a>
<a href="https://github.com/aodsup">
  <img src="https://github.com/aodsup.png" width="80" alt="aodsup"/>
</a>
