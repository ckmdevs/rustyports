// Author: ckmdevs
// Version: 1.0.0

// main.rs just runs things in order. The real work is in the other files:
//   cli.rs      -> flags + targets
//   limits.rs   -> socket limits
//   adaptive.rs -> remembers timeouts
//   scanner.rs  -> the actual scanning
//   nmap.rs     -> nmap / banners afterwards

mod adaptive;
mod cli;
mod limits;
mod nmap;
mod scanner;

use clap::Parser;
use colored::*;
use std::process;
use std::time::Instant;

use crate::adaptive::AdaptiveProfile;
use crate::cli::Args;
use crate::scanner::Scanner;

#[tokio::main]
async fn main() {
    #[cfg(windows)]
    {
        // makes the colors work in the Windows terminal
        let _ = colored::control::set_virtual_terminal(true);

        // wpcap.dll lives in the Npcap folder, which isn't on PATH, so add it
        if let Ok(path) = std::env::var("PATH") {
            if !path.contains("Npcap") {
                std::env::set_var("PATH", format!("{};C:\\Windows\\System32\\Npcap", path));
            }
        }
    }

    let args = Args::parse();

    // how many sockets can we actually use?
    let concurrency = limits::optimize_os_limits(args.concurrency);

    // maybe use a smarter timeout from earlier scans
    let mut profile = AdaptiveProfile::load();
    let timeout = profile.effective_timeout(args.timeout_ms);

    // turn "--target" into a list of IPs
    let targets = match cli::resolve_targets(&args) {
        Ok(t) => {
            if t.is_empty() {
                eprintln!("{} No valid targets resolved.", "[!]".red().bold());
                process::exit(1);
            }
            t
        }
        Err(e) => {
            eprintln!("{} Target resolution failed: {}", "[!]".red().bold(), e);
            process::exit(1);
        }
    };

    println!(
        "{} RustyPorts v{} | {} target(s) | Ports {}-{} | {} workers | {}ms timeout",
        "[*]".cyan().bold(),
        env!("CARGO_PKG_VERSION"),
        targets.len().to_string().yellow(),
        args.start,
        args.end,
        concurrency,
        timeout.as_millis()
    );

    let started = Instant::now();

    // go go go
    let scanner = Scanner::new(concurrency, timeout, args.retries);
    let results = scanner.run(&targets, args.start..=args.end).await;

    let elapsed = started.elapsed();

    // remember how it went for next time
    profile.record_run(elapsed, results.total_open_ports(), targets.len());
    let _ = profile.save();

    // print what we found, one host at a time
    for (ip, open_ports) in &results.hosts {
        if open_ports.is_empty() {
            continue;
        }

        let mut port_list: Vec<String> = Vec::new();
        for port in open_ports {
            port_list.push(port.to_string().green().bold().to_string());
        }

        println!(
            "\n{} Host {} -> Open ports: {}",
            "[+]".green().bold(),
            ip.to_string().bold(),
            port_list.join(", ")
        );

        if !args.no_nmap {
            nmap::dispatch(*ip, open_ports, &args.nmap_args).await;
        }
    }

    println!(
        "\n{} Sweep finished in {:.2?}, found {} open port(s) across {} host(s).",
        "[*]".cyan().bold(),
        elapsed,
        results.total_open_ports().to_string().green().bold(),
        results.hosts.len()
    );
}
