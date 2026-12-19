// Author: ckmdevs
// Version: 1.0.0

// Command line stuff: what flags exist and how we turn "--target" into real IPs.

use clap::Parser;
use ipnetwork::IpNetwork;
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "RustyPorts", version, about = "MEGA FAST PORT SCANNER!")]
pub struct Args {
    /// Target IP, hostname, CIDR block (e.g. 192.168.1.0/24), or a comma-separated list
    #[arg(short, long)]
    pub target: Option<String>,

    /// File with one target per line (lines starting with # are skipped)
    #[arg(short = 'f', long)]
    pub file: Option<PathBuf>,

    /// First port to scan
    #[arg(long, default_value_t = 1)]
    pub start: u16,

    /// Last port to scan
    #[arg(long, default_value_t = 65535)]
    pub end: u16,

    /// How many sockets can be open at once (connect scanner only)
    #[arg(short, long, default_value_t = 10000)]
    pub concurrency: usize,

    /// How long to wait for replies, in milliseconds
    #[arg(long, default_value_t = 15)]
    pub timeout_ms: u64,

    /// Extra passes over ports that stayed quiet (raw scanner always does at least 1)
    #[arg(long, default_value_t = 0)]
    pub retries: u8,

    /// Skip the nmap step at the end
    #[arg(long, default_value_t = false)]
    pub no_nmap: bool,

    /// Flags for nmap (allow_hyphen_values so clap doesn't freak out about "-sV")
    #[arg(long, default_value = "-sV -sC", allow_hyphen_values = true)]
    pub nmap_args: String,
}

// Takes --target and --file and gives back a clean list of IPs.
// Each entry can be an IP, a CIDR block or a hostname.
pub fn resolve_targets(args: &Args) -> Result<Vec<IpAddr>, String> {
    let mut entries: Vec<String> = Vec::new();

    // --target can be "1.1.1.1,8.8.8.8"
    if let Some(target_str) = &args.target {
        for part in target_str.split(',') {
            let part = part.trim();
            if !part.is_empty() {
                entries.push(part.to_string());
            }
        }
    }

    // --file has one target per line
    if let Some(path) = &args.file {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => return Err(format!("Failed to read target file {:?}: {}", path, e)),
        };
        for line in content.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                entries.push(line.to_string());
            }
        }
    }

    if entries.is_empty() {
        return Err("Specify at least --target <IP/CIDR/HOST> or --file <PATH>".to_string());
    }

    let mut ips: Vec<IpAddr> = Vec::new();

    for entry in entries {
        if let Ok(ip) = entry.parse::<IpAddr>() {
            // plain IP, easy
            ips.push(ip);
        } else if let Ok(net) = entry.parse::<IpNetwork>() {
            // CIDR block like 192.168.0.0/24
            match net {
                IpNetwork::V4(v4) if v4.prefix() < 31 => {
                    // skip the network and broadcast addresses, nobody lives there
                    let network = v4.network();
                    let broadcast = v4.broadcast();
                    for ip in v4.iter() {
                        if ip != network && ip != broadcast {
                            ips.push(IpAddr::V4(ip));
                        }
                    }
                }
                _ => {
                    for ip in net.iter() {
                        ips.push(ip);
                    }
                }
            }
        } else if let Ok(addrs) = format!("{}:80", entry).to_socket_addrs() {
            // hostname, ask DNS (the :80 is only there so the lookup works)
            let mut found_any = false;
            for addr in addrs {
                ips.push(addr.ip());
                found_any = true;
            }
            if !found_any {
                return Err(format!("Could not resolve hostname: '{}'", entry));
            }
        } else {
            return Err(format!("Invalid IP, CIDR, or hostname target: '{}'", entry));
        }
    }

    // sort + remove doubles so we don't scan the same box twice
    ips.sort_unstable();
    ips.dedup();
    Ok(ips)
}
