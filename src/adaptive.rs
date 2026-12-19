// Author: aodsup
// Version: 1.0.0

// Remembers how long old scans took, so the next scan can guess a better timeout.
// Tiny memory saved in ~/.rustyports_profile.json

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

// This is the timeout the CLI uses if you don't pass --timeout-ms.
// We only swap in the learned timeout when you left it alone.
const CLI_DEFAULT_TIMEOUT_MS: u64 = 15;

#[derive(Serialize, Deserialize, Default)]
pub struct AdaptiveProfile {
    pub total_scans: u64,
    pub ewma_ms_per_host: f64,
    pub recommended_timeout_ms: u64,
}

impl AdaptiveProfile {
    fn storage_path() -> Option<PathBuf> {
        // HOME on Linux/Mac, USERPROFILE on Windows
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(|dir| PathBuf::from(dir).join(".rustyports_profile.json"))
    }

    // Load the saved file. No file (or broken file)? Start fresh.
    pub fn load() -> Self {
        let path = match Self::storage_path() {
            Some(p) => p,
            None => return AdaptiveProfile::default(),
        };
        let data = match fs::read_to_string(path) {
            Ok(d) => d,
            Err(_) => return AdaptiveProfile::default(),
        };
        match serde_json::from_str(&data) {
            Ok(profile) => profile,
            Err(_) => AdaptiveProfile::default(),
        }
    }

    // Pick the timeout for this run.
    // Learned value only counts after 2+ scans, and if you didn't set your own.
    pub fn effective_timeout(&self, cli_timeout_ms: u64) -> Duration {
        if cli_timeout_ms == CLI_DEFAULT_TIMEOUT_MS
            && self.total_scans >= 2
            && self.recommended_timeout_ms > 0
        {
            Duration::from_millis(self.recommended_timeout_ms)
        } else {
            Duration::from_millis(cli_timeout_ms)
        }
    }

    // Add one finished scan to the running average.
    pub fn record_run(&mut self, elapsed: Duration, _open_ports: usize, host_count: usize) {
        if host_count == 0 {
            return; // dividing by zero is bad :(
        }

        let ms_per_host = elapsed.as_millis() as f64 / host_count as f64;

        if self.total_scans == 0 {
            self.ewma_ms_per_host = ms_per_host;
        } else {
            // new scan counts 30%, history counts 70%
            self.ewma_ms_per_host = 0.3 * ms_per_host + 0.7 * self.ewma_ms_per_host;
        }
        self.total_scans += 1;

        // slower scans get a longer timeout, but stay between 15ms and 150ms
        let scaled = (self.ewma_ms_per_host / 150.0).round() as u64;
        self.recommended_timeout_ms = scaled.clamp(15, 150);
    }

    pub fn save(&self) -> Result<(), std::io::Error> {
        if let Some(path) = Self::storage_path() {
            let json = serde_json::to_string_pretty(self)?;
            fs::write(path, json)?;
        }
        Ok(())
    }
}
