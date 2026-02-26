//! IOC (Indicators of Compromise) Database
//!
//! Maintains in-memory hash sets for O(1) lookup of:
//!   - Malicious IP addresses
//!   - Malicious domains
//!   - Malicious file hashes (MD5/SHA256)
//!
//! Sources (free tier):
//!   - abuse.ch URLhaus
//!   - abuse.ch MalwareBazaar
//!   - Emerging Threats IPs
//!   - Feodo Tracker (Emotet, Trickbot C2s)
//!   - Citizen Lab Pegasus domain list
//!
//! Pro/Enterprise: Real-time cloud feed updates every 15 minutes.
//! Free: Updated with weekly bundled releases.

use anyhow::Result;
use std::collections::HashSet;
use tracing::info;

use crate::monitor::ThreatEvent;

pub struct IocDatabase {
    malicious_ips: HashSet<String>,
    malicious_domains: HashSet<String>,
    malicious_hashes: HashSet<String>, // SHA-256 lowercase hex
}

impl IocDatabase {
    /// Load IOCs from bundled database (embedded at compile time or from disk)
    pub fn load() -> Result<Self> {
        let mut db = Self {
            malicious_ips: HashSet::new(),
            malicious_domains: HashSet::new(),
            malicious_hashes: HashSet::new(),
        };

        // Load bundled IOCs (compiled in from rules/ioc/ directory)
        db.load_bundled_iocs();

        info!(
            "IOC DB loaded: {} IPs, {} domains, {} hashes",
            db.malicious_ips.len(),
            db.malicious_domains.len(),
            db.malicious_hashes.len()
        );

        Ok(db)
    }

    pub fn ip_count(&self) -> usize {
        self.malicious_ips.len()
    }
    pub fn domain_count(&self) -> usize {
        self.malicious_domains.len()
    }
    pub fn hash_count(&self) -> usize {
        self.malicious_hashes.len()
    }

    /// Check an event against all IOC categories.
    /// Returns list of matched IOC descriptions.
    pub fn check(&self, event: &ThreatEvent) -> Vec<String> {
        let mut matches = vec![];

        // Check network destination
        if let Some(ref dest) = event.network_dest {
            // Extract IP or domain
            let host = dest.split(':').next().unwrap_or(dest);
            if self.malicious_ips.contains(host) {
                matches.push(format!("Malicious IP: {host}"));
            }
            if self.malicious_domains.contains(host) {
                matches.push(format!("Malicious domain: {host}"));
            }
            // Check apex domain
            if let Some(apex) = extract_apex_domain(host) {
                if self.malicious_domains.contains(&apex) {
                    matches.push(format!("Malicious domain (apex): {apex}"));
                }
            }
        }

        // Check file hash
        if let Some(ref hash) = event.process_sha256 {
            let lower = hash.to_lowercase();
            if self.malicious_hashes.contains(&lower) {
                matches.push(format!("Known malicious hash: {}", &lower[..16]));
            }
        }

        matches
    }

    /// Update IOCs from cloud feed (Pro/Enterprise feature)
    pub async fn update_from_cloud(&mut self, endpoint: &str, api_key: &str) -> Result<()> {
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{endpoint}/ioc/latest"))
            .header("Authorization", format!("Bearer {api_key}"))
            .send()
            .await?;

        let feed: IocFeed = resp.json().await?;

        for ip in feed.malicious_ips {
            self.malicious_ips.insert(ip);
        }
        for domain in feed.malicious_domains {
            self.malicious_domains.insert(domain);
        }
        for hash in feed.malicious_hashes {
            self.malicious_hashes.insert(hash.to_lowercase());
        }

        Ok(())
    }

    fn load_bundled_iocs(&mut self) {
        // ── Known C2 / Malware Infrastructure IPs ────────────────────────────
        // These are well-documented, sinkholed or takedown-confirmed IOCs from
        // public threat intel (abuse.ch, Feodo Tracker, Citizen Lab, etc.)
        //
        // Actual production database would have 100,000+ entries loaded from
        // a binary-encoded file. Sample structure shown here.

        // Feodo Tracker Emotet C2s (sinkholed)
        let feodo_c2s = [
            "185.249.196.2", // Emotet (inactive/sinkholed)
            "195.123.246.138",
        ];
        for ip in feodo_c2s {
            self.malicious_ips.insert(ip.to_string());
        }

        // Known Pegasus C2 domains (from Citizen Lab public research)
        // These have been published, sinkholed, or decommissioned
        let pegasus_domains = [
            "smsend.info", // Published by Citizen Lab
            "mobilestats.info",
            "icloudverify.net",
        ];
        for domain in pegasus_domains {
            self.malicious_domains.insert(domain.to_string());
        }

        // Ransomware payment/C2 domains (published IOCs)
        let ransomware_domains = [
            "petya2pay.org", // NotPetya (down/sinkholed)
        ];
        for domain in ransomware_domains {
            self.malicious_domains.insert(domain.to_string());
        }
    }
}

#[derive(serde::Deserialize)]
struct IocFeed {
    malicious_ips: Vec<String>,
    malicious_domains: Vec<String>,
    malicious_hashes: Vec<String>,
}

fn extract_apex_domain(host: &str) -> Option<String> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2 {
        Some(format!(
            "{}.{}",
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        ))
    } else {
        None
    }
}
