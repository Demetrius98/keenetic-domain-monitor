//! Fixed release format shared by the unprivileged client and the installer.
use anyhow::{Context, Result, ensure};
use ring::{digest, signature};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const DATA: &str = "/opt/var/lib/domain-monitor";
pub const CONTROL: &str = "/opt/var/lib/dm-updater";
pub const KEY: &str = "/opt/etc/domain-monitor.pub";
pub const LIMIT: usize = 24 * 1024 * 1024;
pub const BINARY: &str = "domain-monitor-aarch64";
pub const SIG: &str = "domain-monitor.sig";

#[derive(Deserialize, Serialize, Clone, Default, Debug)]
pub struct Report {
    pub id: u64,
    pub ts: i64,
    pub version: String,
    pub previous: String,
    pub message: String,
    pub blocked: String,
}
#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub id: u64,
    pub from: String,
    pub to: String,
    pub rollback: bool,
}

// A stable release sorts after all of its prereleases.
pub type Version = (u32, u32, u32, u32);
pub fn version(s: &str) -> Option<Version> {
    fn num(s: &str) -> Option<u32> {
        if s.is_empty()
            || s.len() > 9
            || s.len() > 1 && s.starts_with('0')
            || !s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        s.parse().ok()
    }
    let (core, rank) = match s.split_once("-beta.") {
        Some((core, n)) => (core, num(n)?),
        None => (s, u32::MAX),
    };
    let mut nums = core.split('.');
    let v = (
        num(nums.next()?)?,
        num(nums.next()?)?,
        num(nums.next()?)?,
        rank,
    );
    (nums.next().is_none()).then_some(v)
}

pub fn verify(key: &[u8], ver: &str, bytes: &[u8], sig: &[u8]) -> Result<()> {
    ensure!(
        version(ver).is_some() && bytes.len() <= LIMIT && bytes.len() >= 64,
        "Неверный формат сборки"
    );
    ensure!(
        bytes.starts_with(b"\x7fELF\x02\x01") && bytes[18..20] == [183, 0],
        "Нужна версия для Linux ARM64"
    );
    let mut body = format!("domain-monitor-aarch64\n{ver}\n").into_bytes();
    body.extend(digest::digest(&digest::SHA256, bytes).as_ref());
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(&body, sig)
        .ok()
        .context("Подпись сборки не прошла проверку")
}
pub fn report(dir: &Path) -> Option<Report> {
    serde_json::from_slice(&std::fs::read(dir.join("status.json")).ok()?).ok()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn semantic_order() {
        assert!(version("1.11.0") > version("1.9.8"));
        assert!(version("1.11.0") > version("1.11.0-beta.2"));
        assert!(version("1.11.0-beta.2") > version("1.10.9"));
        for v in [
            "01.2.3",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc",
            "1.2.3-beta.",
            "+1.0.0",
            "../../bin/sh",
        ] {
            assert!(version(v).is_none())
        }
    }
    #[test]
    fn verify_binds_version_architecture_and_content() {
        use ring::signature::KeyPair;
        let key = signature::Ed25519KeyPair::from_seed_unchecked(&[72; 32]).unwrap();
        let mut bin = [0u8; 100];
        bin[..6].copy_from_slice(b"\x7fELF\x02\x01");
        bin[18] = 183;
        let mut data = b"domain-monitor-aarch64\n1.4.2\n".to_vec();
        data.extend(digest::digest(&digest::SHA256, &bin).as_ref());
        let sig = key.sign(&data);
        let check =
            |v: &str, b: &[u8]| verify(key.public_key().as_ref(), v, b, sig.as_ref()).is_ok();
        assert!(check("1.4.2", &bin));
        assert!(!check("1.4.2", &bin[..60]));
        let mut other = bin;
        other[18] = 62;
        assert!(!check("1.4.2", &other));
        assert!(!check("1.4.3", &bin));
        bin[99] = 42;
        assert!(!check("1.4.2", &bin));
    }
}
