// Author: aodsup
// Version: 1.0.0

// After the scan: give the open ports to nmap for the deep look.
// No nmap installed? We peek at the banners ourselves.

use colored::*;
use futures::stream::{self, StreamExt};
use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;

// Runs nmap on the open ports of one host.
pub async fn dispatch(ip: IpAddr, open_ports: &[u16], nmap_args: &str) {
    if open_ports.is_empty() {
        return;
    }

    // is nmap even installed? "nmap --version" will tell us
    let nmap_installed = Command::new("nmap")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);

    if !nmap_installed {
        println!(
            "{} nmap not found, grabbing banners on {} instead",
            "[*]".cyan().bold(),
            ip.to_string().yellow()
        );
        grab_banners(ip, open_ports).await;
        return;
    }

    // nmap wants ports like 22,80,443
    let mut ports_csv = String::new();
    for (i, port) in open_ports.iter().enumerate() {
        if i > 0 {
            ports_csv.push(',');
        }
        ports_csv.push_str(&port.to_string());
    }

    println!(
        "{} Passing {} port(s) on {} to nmap ({})",
        "[*]".cyan().bold(),
        open_ports.len(),
        ip.to_string().yellow(),
        ports_csv
    );

    let mut cmd = Command::new("nmap");
    for flag in nmap_args.split_whitespace() {
        cmd.arg(flag);
    }
    cmd.arg("-p").arg(&ports_csv).arg(ip.to_string());
    let _ = cmd.status().await;
}

// Knock on every open port (64 at a time) and print what they say back.
async fn grab_banners(ip: IpAddr, open_ports: &[u16]) {
    let mut results: Vec<(u16, String)> = stream::iter(open_ports.iter().copied())
        .map(|port| async move {
            let banner = probe_banner(SocketAddr::new(ip, port)).await;
            (port, banner)
        })
        .buffer_unordered(64)
        .collect()
        .await;

    // they finish in random order, so sort by port
    results.sort_by_key(|(port, _)| *port);

    for (port, banner) in results {
        if !banner.is_empty() {
            println!("    {}/tcp: {}", port.to_string().bold(), banner.dimmed());
        }
    }
}

async fn probe_banner(addr: SocketAddr) -> String {
    let connect_result = timeout(Duration::from_millis(300), TcpStream::connect(addr)).await;
    let mut stream = match connect_result {
        Ok(Ok(s)) => s,
        _ => return String::new(), // couldn't connect, no banner for you
    };

    let mut buf = [0u8; 256];

    // some servers (ssh, ftp, smtp) say hi first, so wait a sec
    if let Ok(Ok(n)) = timeout(Duration::from_millis(200), stream.read(&mut buf)).await {
        if n > 0 {
            return sanitize_banner(&buf[..n]);
        }
    }

    // web servers are shy, poke them with a HEAD request
    let _ = stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n").await;
    if let Ok(Ok(n)) = timeout(Duration::from_millis(250), stream.read(&mut buf)).await {
        if n > 0 {
            return sanitize_banner(&buf[..n]);
        }
    }

    String::new()
}

// Keep the first line only, no weird characters, max 80 chars.
fn sanitize_banner(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect::<String>()
        .trim()
        .to_string()
}
