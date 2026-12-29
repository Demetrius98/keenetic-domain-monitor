use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
pub fn save_private(path: &Path, body: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("new");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(body)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)?;
    Ok(())
}
#[derive(Clone, Deserialize, Serialize)]
pub struct Account {
    pub username: String,
    pub hash: String,
}
impl Account {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let account = if raw.starts_with("$argon2") {
            Self {
                username: "monitor".into(),
                hash: raw.trim().to_owned(),
            }
        } else {
            serde_json::from_str(&raw)
                .map_err(|_| anyhow::anyhow!("Ошибка чтения учётной записи"))?
        };
        ensure!(
            argon2::PasswordHash::new(&account.hash).is_ok(),
            "Некорректный файл учётной записи"
        );
        Ok(account)
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        save_private(path, &serde_json::to_vec(self)?)
    }
}
pub fn domain(v: &str) -> Result<String> {
    let s = v.trim().trim_end_matches('.').to_lowercase();
    ensure!(
        s.chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '.'),
        "Нужно имя без протокола, пути и порта"
    );
    let url::Host::Domain(s) = url::Host::parse(&s)? else {
        anyhow::bail!("Введите домен, а не IP")
    };
    ensure!(
        s.len() <= 253
            && s.contains('.')
            && s.split('.').all(|l| !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')),
        "Некорректный домен"
    );
    ensure!(
        ![
            ".local",
            ".lan",
            ".internal",
            ".localhost",
            ".arpa",
            ".home"
        ]
        .iter()
        .any(|z| s.ends_with(z)),
        "Только публичные домены"
    );
    Ok(s)
}
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_documentation()
                || a == 0
                || a >= 224
                || a == 100 && (64..128).contains(&b)
                || a == 198 && (18..20).contains(&b)
                || a == 192 && b == 0 && c == 0
                || a == 192 && b == 88 && c == 99)
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (a & 0xe000) == 0x2000
                && a != 0x2002
                && !(a == 0x2001 && (b == 0xdb8 || b < 0x200))
                && !(a == 0x3fff && b < 4096)
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Target {
    pub name: String,
    pub group: String,
    pub enabled: bool,
    pub interval: u64,
    pub start: u16,
    pub end: u16,
    pub tcp: u16,
    pub http: u16,
    pub https: u16,
    pub quic: u16,
    pub ping: bool,
    pub ipv6: bool,
    pub require_quic: bool,
    pub path: String,
}
impl Default for Target {
    fn default() -> Self {
        Self {
            name: String::new(),
            group: String::new(),
            enabled: true,
            interval: 0,
            start: 0,
            end: 0,
            tcp: 443,
            http: 80,
            https: 443,
            quic: 443,
            ping: true,
            ipv6: true,
            require_quic: false,
            path: "/".into(),
        }
    }
}
impl Target {
    pub fn from_name(s: &str) -> Result<Self> {
        Ok(Self {
            name: domain(s)?,
            ..Default::default()
        })
    }
    pub fn valid(&mut self) -> Result<()> {
        self.name = domain(&self.name)?;
        ensure!(
            self.group.chars().count() <= 48 && !self.group.chars().any(char::is_control),
            "Проверьте группу"
        );
        ensure!(
            self.start < 1440
                && self.end < 1440
                && (self.interval == 0 || (60..=86400).contains(&self.interval)),
            "Проверьте расписание"
        );
        ensure!(
            self.path.starts_with('/')
                && !self.path.starts_with("//")
                && self.path.len() <= 256
                && self
                    .path
                    .bytes()
                    .all(|c| c.is_ascii_graphic() && c != b'\\' && c != b'#'),
            "Проверьте путь"
        );
        ensure!(!self.require_quic || self.quic > 0, "Укажите порт HTTP/3");
        Ok(())
    }
    pub fn active(&self, min: u16) -> bool {
        self.enabled
            && (self.start == self.end
                || if self.start < self.end {
                    min >= self.start && min < self.end
                } else {
                    min >= self.start || min < self.end
                })
    }
    pub fn every(&self, c: &Settings) -> i64 {
        (if self.interval > 0 {
            self.interval
        } else {
            c.interval
        }) as i64
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mail {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub from: String,
    pub sender_name: String,
    pub to: String,
    pub login: String,
    pub password: String,
    pub daily: bool,
    pub ip_change: bool,
    pub expiry: bool,
}
impl Default for Mail {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 465,
            from: String::new(),
            sender_name: String::new(),
            to: String::new(),
            login: String::new(),
            password: String::new(),
            daily: true,
            ip_change: false,
            expiry: true,
        }
    }
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RetentionGrace {
    pub previous_days: i64,
    pub apply_at: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub interval: u64,
    pub timeout: u64,
    pub retries: u8,
    pub pause: u64,
    pub parallel: usize,
    pub days: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_grace: Option<RetentionGrace>,
    pub failures: u32,
    pub utc: i64,
    pub local_dns: IpAddr,
    pub provider: Option<IpAddr>,
    pub compare: bool,
    pub mail: Mail,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            interval: 300,
            timeout: 5,
            retries: 2,
            pause: 3,
            parallel: 5,
            days: 30,
            retention_grace: None,
            failures: 3,
            utc: 3,
            local_dns: "192.168.1.1".parse().unwrap(),
            provider: None,
            compare: true,
            mail: Mail::default(),
        }
    }
}
impl Settings {
    pub fn active_days(&self) -> i64 {
        self.retention_grace.map_or(self.days, |g| g.previous_days)
    }

    // Only the server chooses the protected duration and the deadline.
    pub fn grace_for(&self, days: i64, at: i64) -> Option<RetentionGrace> {
        if days == self.days {
            return self.retention_grace;
        }
        let previous_days = self.active_days();
        (days < previous_days).then_some(RetentionGrace {
            previous_days,
            apply_at: at + 3 * 86_400,
        })
    }

    pub fn valid(&self) -> Result<()> {
        ensure!(
            (60..=86400).contains(&self.interval)
                && (1..=15).contains(&self.timeout)
                && self.retries <= 3
                && self.pause <= 30
                && (1..=8).contains(&self.parallel)
                && (1..=365).contains(&self.days)
                && self.retention_grace.is_none_or(|g| {
                    g.apply_at > 0 && self.days < g.previous_days && g.previous_days <= 365
                })
                && (1..=10).contains(&self.failures)
                && (-12..=14).contains(&self.utc),
            "Параметры за пределами диапазона"
        );
        let m = &self.mail;
        ensure!(
            [465, 587].contains(&m.port) && m.password.len() <= 512 && m.login.len() <= 254,
            "Порт SMTP должен быть 465 или 587"
        );
        if !m.host.is_empty() {
            domain(&m.host)?;
        }
        ensure!(
            m.sender_name.chars().count() <= 80 && !m.sender_name.chars().any(char::is_control),
            "Проверьте имя отправителя"
        );
        for address in [&m.from, &m.to] {
            ensure!(
                address.is_empty()
                    || (address.len() <= 254 && address.parse::<lettre::Address>().is_ok()),
                "Проверьте адреса отправителя и получателя"
            );
        }
        if m.enabled {
            ensure!(
                !m.host.is_empty()
                    && !m.password.is_empty()
                    && m.to.parse::<lettre::Address>().is_ok()
                    && m.from.parse::<lettre::Address>().is_ok(),
                "Укажите сервер, почту отправителя, получателя и пароль приложения"
            );
        }
        Ok(())
    }
}
#[derive(Default, Clone, Debug, Deserialize, Serialize)]
pub struct Test {
    pub status: String,
    pub ms: u64,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days: Option<i64>,
}
impl Test {
    pub fn new(status: &str, ms: u64, detail: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            ms,
            detail: detail.into(),
            days: None,
        }
    }
    pub fn ok(&self) -> bool {
        self.status == "ok"
    }
}
#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct Answer {
    pub server: String,
    pub transport: String,
    pub kind: String,
    pub status: String,
    pub ms: u64,
    pub ips: Vec<IpAddr>,
    pub cname: Vec<String>,
    pub ttl: Option<u32>,
    pub detail: String,
}
#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct Sample {
    pub ts: i64,
    pub state: String,
    pub cause: String,
    pub ips: Vec<IpAddr>,
    pub dns: Vec<Answer>,
    pub tests: BTreeMap<String, Test>,
    pub tries: u8,
    pub elapsed: u64,
}
impl Sample {
    // 1 = all checked address families succeeded, 2 = partial or 4xx,
    // 3 = all failed. No HTTPS request means no observation.
    pub fn https_state(&self) -> Option<u8> {
        let mut statuses = ["https4", "https6"]
            .iter()
            .filter_map(|k| self.tests.get(*k))
            .map(|v| v.status.as_str())
            .filter(|v| matches!(*v, "ok" | "warn" | "fail"));
        let first = statuses.next()?;
        Some(if !statuses.all(|s| s == first) {
            2
        } else {
            match first {
                "ok" => 1,
                "fail" => 3,
                _ => 2,
            }
        })
    }
    pub fn timing(&self, key: &str) -> Option<u64> {
        if key == "dns" {
            return self
                .dns
                .iter()
                .find(|x| x.server.starts_with("Keenetic") && x.status == "ok")
                .map(|x| x.ms);
        }
        self.tests
            .iter()
            .find(|(k, t)| {
                k.trim_end_matches(['4', '6']) == key && t.ms > 0 && (t.ok() || t.status == "warn")
            })
            .map(|(_, t)| t.ms)
    }
    pub fn expires(&self) -> Option<i64> {
        self.tests.values().filter_map(|x| x.days).min()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalize() {
        assert_eq!(domain("Яндекс.РФ.").unwrap(), "xn--d1acpjx3f.xn--p1ai");
        for n in [
            "127.0.0.1",
            "0x7f000001",
            "foo..com",
            "https://foo.com",
            "a.b:22",
            "x.local",
        ] {
            assert!(domain(n).is_err())
        }
    }
    #[test]
    fn guard() {
        for ip in [
            "127.0.0.1",
            "192.168.1.1",
            "100.64.0.3",
            "169.254.169.254",
            "198.51.100.11",
            "::1",
            "::ffff:127.0.0.1",
            "fd00::1",
        ] {
            assert!(!public(ip.parse().unwrap()))
        }
    }
    #[test]
    fn overnight() {
        let t = Target {
            start: 1350,
            end: 300,
            ..Default::default()
        };
        assert!(t.active(130));
        assert!(t.active(1400));
        assert!(!t.active(500));
    }
}

#[cfg(test)]
#[path = "../tests/rust/model.rs"]
mod regression;
