// Author: ckmdevs
// Version: 1.0.0

// Figures out how many sockets the OS will let us open without crying.

use colored::*;

// Give it the number you WANT, get back the number you can safely HAVE.
pub fn optimize_os_limits(requested_concurrency: usize) -> usize {
    #[cfg(unix)]
    {
        use rlimit::{increase_nofile_limit, Resource};

        // ask for a bit extra, we also need files and stuff for nmap
        let wanted = (requested_concurrency + 1024) as u64;

        match increase_nofile_limit(wanted) {
            Ok(new_limit) => {
                let safe_max = (new_limit as usize).saturating_sub(512).max(100);
                if requested_concurrency > safe_max {
                    println!(
                        "{} ulimit capped at {}, lowering concurrency to {}",
                        "[!]".yellow().bold(),
                        new_limit,
                        safe_max
                    );
                    safe_max
                } else {
                    requested_concurrency
                }
            }
            Err(_) => {
                // couldn't raise it (docker or something), so work with what we have
                let current = match Resource::NOFILE.get() {
                    Ok((soft, _)) => soft as usize,
                    Err(_) => 1024,
                };
                let safe_max = current.saturating_sub(256).max(100);
                requested_concurrency.min(safe_max)
            }
        }
    }

    #[cfg(windows)]
    {
        // Windows only has ~16k ephemeral ports. Go past 12k and sockets run out.
        const WINDOWS_SAFE_CAP: usize = 12_000;

        if requested_concurrency > WINDOWS_SAFE_CAP {
            println!(
                "{} Windows only has ~16k ephemeral ports, capping concurrency at {}",
                "[!]".yellow().bold(),
                WINDOWS_SAFE_CAP
            );
            WINDOWS_SAFE_CAP
        } else {
            requested_concurrency
        }
    }
}
