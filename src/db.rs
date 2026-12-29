use crate::model::*;
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json, value::RawValue};
use std::{collections::VecDeque, path::Path};
const YEAR: i64 = 365 * 86400;
fn chart_bucket(period: i64) -> i64 {
    match period {
        0..=86400 => 60,
        86401..=604800 => 600,
        604801..=2592000 => 1800,
        _ => 21600,
    }
}

// Keep points packed until Axum writes the response. A tree of JSON Values
// for every number, copied again into the response, was the main chart peak.
type LinePoint = (i64, &'static str, Option<u64>, Option<u64>);
type SamplePoint = (
    i64,
    &'static str,
    Option<u64>,
    Option<u64>,
    Option<u64>,
    Option<u64>,
);
type UsagePoint = (i64, Option<f64>, Option<f64>, Option<f64>);
type WebPoint = (i64, Option<u64>, [u64; 4]);

#[derive(Serialize)]
pub struct History {
    rows: Vec<SamplePoint>,
    up: u64,
    total: u64,
    bucket: i64,
    changes: VecDeque<Value>,
    outages: VecDeque<Value>,
}

#[derive(Serialize)]
pub struct Charts {
    rows: Vec<WebPoint>,
    counts: [u64; 4],
    samples: u64,
    avg: Option<u64>,
    peak: Option<u64>,
    bucket: i64,
    ts: i64,
}

#[derive(Serialize)]
pub struct Usage {
    rows: Vec<UsagePoint>,
    bucket: i64,
    samples: u32,
    avg: [Option<f64>; 3],
    peak: [Option<f64>; 3],
    ts: i64,
}

#[derive(Serialize)]
pub struct SiteSummary {
    target: Target,
    notify_down: bool,
    last: Option<Box<RawValue>>,
    n: u64,
    good: u64,
    fail: u32,
    incident: bool,
}

// Bound chart memory even at one probe per minute. The original rows stay in SQLite.
#[derive(Default)]
struct Series {
    width: i64,
    first: Option<i64>,
    last: i64,
    worst: usize,
    sum: [u64; 4],
    count: [u64; 4],
    rows: Vec<SamplePoint>,
}
impl Series {
    fn new(period: i64) -> Self {
        let width = match period {
            0..=86400 => 1,
            86401..=604800 => 300,
            604801..=2592000 => 1800,
            _ => 21600,
        };
        Self {
            width,
            ..Default::default()
        }
    }
    fn add(&mut self, ts: i64, state: &str, values: [Option<u64>; 4]) {
        if self
            .first
            .is_some_and(|t| ts / self.width != t / self.width)
        {
            self.flush()
        }
        self.first.get_or_insert(ts);
        self.last = ts;
        self.worst = self.worst.max(match state {
            "down" => 2,
            "partial" => 1,
            _ => 0,
        });
        for (i, v) in values.into_iter().enumerate() {
            if let Some(x) = v {
                self.sum[i] += x;
                self.count[i] += 1
            }
        }
    }
    fn flush(&mut self) {
        if self.first.take().is_none() {
            return;
        }
        let mean = |i: usize| (self.sum[i] + self.count[i] / 2).checked_div(self.count[i]);
        self.rows.push((
            self.last,
            (["up", "partial", "down"][self.worst]),
            mean(0),
            mean(1),
            mean(2),
            mean(3),
        ));
        self.sum = [0; 4];
        self.count = [0; 4];
        self.worst = 0;
    }
}

// Stream the raw measurements so even the yearly view uses bounded memory.
#[derive(Default)]
struct UsageStats {
    sum: [f64; 3],
    max: [Option<f64>; 3],
    count: [u32; 3],
}
impl UsageStats {
    fn add(&mut self, values: [Option<f64>; 3]) {
        for (i, v) in values.into_iter().enumerate() {
            if let Some(x) = v {
                self.sum[i] += x;
                self.max[i] = Some(self.max[i].map_or(x, |m| m.max(x)));
                self.count[i] += 1;
            }
        }
    }
    fn averages(&self) -> [Option<f64>; 3] {
        std::array::from_fn(|i| (self.count[i] > 0).then(|| self.sum[i] / f64::from(self.count[i])))
    }
    fn point(&self, stamp: i64) -> UsagePoint {
        let [cpu, ram, disk] = self.averages();
        (stamp, cpu, ram, disk)
    }
}

#[derive(Default)]
struct WebBucket {
    last: i64,
    counts: [u64; 4],
    sum: u64,
    count: u64,
    peak: Option<u64>,
}
impl WebBucket {
    fn add(&mut self, ts: i64, status: usize, latency: Option<u64>) {
        self.last = ts;
        self.counts[status] += 1;
        if let Some(ms) = latency {
            self.sum += ms;
            self.count += 1;
            self.peak = Some(self.peak.map_or(ms, |peak| peak.max(ms)));
        }
    }
    fn avg(&self) -> Option<u64> {
        (self.sum + self.count / 2).checked_div(self.count)
    }
    fn point(&self) -> WebPoint {
        (self.last, self.avg(), self.counts)
    }
}

pub struct Db(pub Connection);

// Only outage/recovery notices are subject to the per-domain switch.
pub struct Notice {
    pub text: String,
    pub outage: Option<String>,
}
impl From<String> for Notice {
    fn from(text: String) -> Self {
        Self { text, outage: None }
    }
}
impl Db {
    pub fn open(file: &Path) -> Result<Self> {
        // Budget in KiB per connection. Keep a small hot set for writes, and
        // a smaller one for sequential history scans (one reader at a time).
        let c = Connection::open(file)?;
        c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA wal_autocheckpoint=256; PRAGMA journal_size_limit=2097152; PRAGMA cache_size=-192;
 CREATE TABLE IF NOT EXISTS sites(name TEXT PRIMARY KEY, opt TEXT NOT NULL,last TEXT,fail INTEGER DEFAULT 0,incident INTEGER DEFAULT 0,expiry INTEGER DEFAULT 0);
 CREATE TABLE IF NOT EXISTS domain_groups(name TEXT PRIMARY KEY NOT NULL);
 CREATE TABLE IF NOT EXISTS app_usage(ts INTEGER PRIMARY KEY,cpu REAL,ram INTEGER,disk INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS outage_mail(
    name TEXT PRIMARY KEY REFERENCES sites(name) ON DELETE CASCADE,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    quiet_recovery INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS samples(name TEXT REFERENCES sites(name) ON DELETE CASCADE,ts INTEGER,state TEXT,dns INTEGER,tcp INTEGER,tls INTEGER,ttfb INTEGER,ips TEXT,cause TEXT, PRIMARY KEY(name,ts)) WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS stamp ON samples(ts);
 CREATE TABLE IF NOT EXISTS https_results(name TEXT NOT NULL,ts INTEGER NOT NULL,status INTEGER NOT NULL CHECK(status BETWEEN 1 AND 3),
 PRIMARY KEY(name,ts),FOREIGN KEY(name,ts) REFERENCES samples(name,ts) ON DELETE CASCADE) WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS events(ts INTEGER,name TEXT,body TEXT);
 CREATE INDEX IF NOT EXISTS event_time ON events(ts);
 CREATE TABLE IF NOT EXISTS flags(key TEXT PRIMARY KEY,value TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS line(ts INTEGER PRIMARY KEY,status TEXT,a INTEGER,b INTEGER);")?;
        let mut db = Self(c);
        if db.flag("groups_v1") != "1" {
            let targets = db.targets()?;
            let tx = db.0.transaction()?;
            for t in targets {
                Self::remember_group(&tx, &t.group)?;
            }
            tx.execute("INSERT OR REPLACE INTO flags VALUES('groups_v1','1')", [])?;
            tx.commit()?;
        }
        // Older versions only kept per-protocol details for the latest sample.
        if db.flag("https_v1") != "1" {
            for target in db.targets()? {
                if let Some(last) = db.latest(&target) {
                    if let Some(status) = last.https_state() {
                        db.0.execute("INSERT OR IGNORE INTO https_results SELECT name,ts,? FROM samples WHERE name=? AND ts=?",params![status,target.name,last.ts])?;
                    }
                }
            }
            db.mark("https_v1", "1")?;
        }
        Ok(db)
    }
    pub fn reader(file: &Path) -> Result<Self> {
        let c = Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        c.execute_batch("PRAGMA cache_size=-96; PRAGMA query_only=ON;")?;
        Ok(Self(c))
    }
    pub fn flag(&self, k: &str) -> String {
        self.0
            .query_row("SELECT value FROM flags WHERE key=?", [k], |r| r.get(0))
            .unwrap_or_default()
    }
    pub fn mark(&self, k: &str, v: &str) -> Result<()> {
        self.0
            .execute("INSERT OR REPLACE INTO flags VALUES(?,?)", [k, v])?;
        Ok(())
    }
    pub fn targets(&self) -> Result<Vec<Target>> {
        let mut st = self.0.prepare("SELECT opt FROM sites ORDER BY name")?;
        let mut r = vec![];
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            r.push(serde_json::from_str(&row?)?)
        }
        Ok(r)
    }
    fn remember_group(conn: &Connection, name: &str) -> Result<()> {
        if !name.is_empty() {
            conn.execute(
                "INSERT OR IGNORE INTO domain_groups(name) VALUES(?)",
                [name],
            )?;
        }
        Ok(())
    }
    pub fn groups(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .0
            .prepare("SELECT name FROM domain_groups ORDER BY name")?;
        Ok(stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }
    pub fn create_group(&self, name: &str) -> Result<()> {
        let name = name.trim();
        ensure!(!name.is_empty(), "Введите название группы");
        ensure!(
            name.chars().count() <= 48 && !name.chars().any(char::is_control),
            "Название должно содержать до 48 символов без управляющих знаков"
        );
        let key = name.to_lowercase();
        ensure!(
            !self
                .groups()?
                .iter()
                .any(|value| value.to_lowercase() == key),
            "Группа с таким названием уже есть"
        );
        Self::remember_group(&self.0, name)
    }
    pub fn add(&mut self, mut ts: Vec<Target>) -> Result<()> {
        ensure!(!ts.is_empty() && ts.len() <= 100, "От 1 до 100 доменов");
        let tx = self.0.transaction()?;
        for t in ts.iter_mut() {
            t.valid()?;
            Self::remember_group(&tx, &t.group)?;
            let v = serde_json::to_string(t)?;
            ensure!(
                tx.execute(
                    "INSERT OR IGNORE INTO sites(name,opt) VALUES (?,?)",
                    params![t.name, v]
                )? == 1,
                "Домен {} уже есть в списке",
                t.name
            );
        }
        ensure!(
            tx.query_row("SELECT count(*) FROM sites", [], |r| r.get::<_, usize>(0))? <= 100,
            "Предел для роутера — 100 доменов"
        );
        tx.commit()?;
        Ok(())
    }
    // Save the whole form atomically. Only a probe configuration change resets the schedule.
    pub fn update(&mut self, mut t: Target, notify_down: Option<bool>) -> Result<bool> {
        t.valid()?;
        let tx = self.0.transaction()?;
        let previous: String = tx
            .query_row("SELECT opt FROM sites WHERE name=?", [&t.name], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("Домен не найден"))?;
        let changed = serde_json::from_str::<Target>(&previous)? != t;
        if changed {
            Self::remember_group(&tx, &t.group)?;
            tx.execute(
                "UPDATE sites SET opt=? WHERE name=?",
                params![serde_json::to_string(&t)?, t.name],
            )?;
        }
        if let Some(enabled) = notify_down {
            Self::write_outage_mail(&tx, &t.name, enabled)?;
        }
        tx.commit()?;
        Ok(changed)
    }
    pub fn set_outage_mail(&self, name: &str, enabled: bool) -> Result<()> {
        Self::write_outage_mail(&self.0, name, enabled)
    }
    fn write_outage_mail(conn: &Connection, name: &str, enabled: bool) -> Result<()> {
        if Self::read_outage_mail(conn, name)? != enabled {
            conn.execute("INSERT INTO outage_mail(name,enabled,quiet_recovery)
                SELECT name,?1,incident FROM sites WHERE name=?2
                ON CONFLICT(name) DO UPDATE SET enabled=excluded.enabled, quiet_recovery=excluded.quiet_recovery",params![enabled,name])?;
        }
        Ok(())
    }
    fn read_outage_mail(conn: &Connection, name: &str) -> Result<bool> {
        conn.query_row(
            "SELECT COALESCE(m.enabled,1) FROM sites s LEFT JOIN outage_mail m ON s.name=m.name WHERE s.name=?",
            [name], |r| r.get(0),
        ).optional()?.ok_or_else(||anyhow::anyhow!("Домен не найден"))
    }
    pub fn outage_enabled(&self, name: &str) -> Result<bool> {
        Self::read_outage_mail(&self.0, name)
    }
    pub fn delete(&mut self, n: &str) -> Result<()> {
        let tx = self.0.transaction()?;
        tx.execute("DELETE FROM sites WHERE name=?", [n])?;
        tx.execute("DELETE FROM events WHERE name=?", [n])?;
        tx.commit()?;
        Ok(())
    }
    pub fn event(&self, name: &str, s: &str) -> Result<()> {
        self.0
            .execute("INSERT INTO events VALUES (?,?,?)", params![now(), name, s])?;
        Ok(())
    }
    pub fn latest(&self, t: &Target) -> Option<Sample> {
        let raw: String = self
            .0
            .query_row("SELECT last FROM sites WHERE name=?", [&t.name], |r| {
                r.get(0)
            })
            .ok()?;
        serde_json::from_str(&raw).ok()
    }
    pub fn result(
        &mut self,
        t: &Target,
        s: &Sample,
        c: &Settings,
        net_down: bool,
    ) -> Result<Vec<Notice>> {
        let old = self.latest(t);
        let Some((text, mut fail, mut incident, mut cert)) = self
            .0
            .query_row(
                "SELECT opt,fail,incident,expiry FROM sites WHERE name=?",
                [&t.name],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u32>(1)?,
                        r.get::<_, bool>(2)?,
                        r.get::<_, bool>(3)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(vec![]);
        };
        if serde_json::from_str::<Target>(&text)? != *t {
            return Ok(vec![]);
        }
        let mut notes: Vec<Notice> = vec![];
        let mut audit = vec![];
        let mut transition = None;
        let was_incident = incident;
        if !net_down {
            if s.state == "down" {
                fail = fail.saturating_add(1);
                if !incident && fail >= c.failures {
                    incident = true;
                    transition = Some(format!("Сбой · {} — {}", t.name, s.cause))
                }
            } else {
                fail = 0;
                if incident && s.state == "up" {
                    incident = false;
                    transition = Some(format!("Доступ восстановлен · {}", t.name))
                }
            }
            if let Some(o) = old.as_ref() {
                if !o.ips.is_empty() && !s.ips.is_empty() && o.ips != s.ips {
                    let e = format!("Изменение IP · {}: {:?} → {:?}", t.name, o.ips, s.ips);
                    if c.mail.ip_change {
                        notes.push(e.into())
                    } else {
                        audit.push(e)
                    }
                }
            }
            if let Some(days) = s.expires() {
                if days <= 14 && !cert && c.mail.expiry {
                    notes.push(format!("Сертификат {} истекает через {days} дн.", t.name).into())
                }
                cert = days <= 14;
            }
        }
        if old.as_ref().is_none_or(|o| o.state != s.state) {
            audit.push(s.cause.clone())
        }
        let tx = self.0.transaction()?;
        if let Some(text) = transition {
            let (enabled, quiet) = tx
                .query_row(
                    "SELECT enabled,quiet_recovery FROM outage_mail WHERE name=?",
                    [&t.name],
                    |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
                )
                .optional()?
                .unwrap_or((true, false));
            if enabled && !(was_incident && quiet) {
                notes.push(Notice {
                    text,
                    outage: Some(t.name.clone()),
                });
            } else {
                audit.push(text);
            }
            if was_incident && quiet {
                tx.execute(
                    "UPDATE outage_mail SET quiet_recovery=0 WHERE name=?",
                    [&t.name],
                )?;
            }
        }
        tx.execute(
            "UPDATE sites SET last=?,fail=?,incident=?,expiry=? WHERE name=?",
            params![serde_json::to_string(s)?, fail, incident, cert, t.name],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?,?)",
            params![
                t.name,
                s.ts,
                s.state,
                s.timing("dns"),
                s.timing("tcp"),
                s.timing("tls"),
                if t.https > 0 {
                    s.timing("https")
                } else {
                    s.timing("http")
                },
                s.ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                s.cause
            ],
        )?;
        if let Some(status) = s.https_state() {
            tx.execute(
                "INSERT INTO https_results(name,ts,status) VALUES(?,?,?)",
                params![t.name, s.ts, status],
            )?;
        }
        for e in notes.iter().map(|n| &n.text).chain(&audit) {
            tx.execute(
                "INSERT INTO events VALUES (?,?,?)",
                params![s.ts, t.name, e],
            )?;
        }
        tx.commit()?;
        Ok(notes)
    }
    pub fn daily_counts(&self, name: &str) -> Result<(u64, u64)> {
        Ok(self.0.query_row("SELECT count(*),count(CASE WHEN state='up' THEN 1 END) FROM samples WHERE name=? AND ts>=?",params![name,now()-86400],|r|Ok((r.get(0)?,r.get(1)?)))?)
    }
    pub fn summary(&self) -> Result<Vec<SiteSummary>> {
        let targets = self.targets()?;
        let mut sites = Vec::with_capacity(targets.len());
        let mut stmt = self
            .0
            .prepare("SELECT fail,incident,last FROM sites WHERE name=?")?;
        for target in targets {
            let (n, good) = self.daily_counts(&target.name)?;
            let (fail, incident, raw): (u32, bool, Option<String>) =
                stmt.query_row([&target.name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            // SQLite already stores the serialized Sample. Validate it without
            // allocating a second copy of every DNS record and protocol result.
            let last = raw.and_then(|s| RawValue::from_string(s).ok());
            let notify_down = self.outage_enabled(&target.name)?;
            sites.push(SiteSummary {
                target,
                notify_down,
                last,
                n,
                good,
                fail,
                incident,
            });
        }
        Ok(sites)
    }
    pub fn charts(&self, name: &str, period: i64) -> Result<Charts> {
        let period = period.clamp(3600, YEAR);
        let bucket = chart_bucket(period);
        let end = now();
        let mut stmt=self.0.prepare("SELECT s.ts,h.status,s.ttfb FROM samples s LEFT JOIN https_results h ON s.name=h.name AND s.ts=h.ts
            WHERE s.name=? AND s.ts BETWEEN ? AND ? ORDER BY s.ts")?;
        let mut raw = stmt.query(params![name, end - period, end])?;
        let mut rows = Vec::new();
        let mut total = WebBucket::default();
        let mut bin = WebBucket::default();
        while let Some(row) = raw.next()? {
            let ts: i64 = row.get(0)?;
            if bin.last != 0 && ts / bucket != bin.last / bucket {
                rows.push(bin.point());
                bin = WebBucket::default();
            }
            let status = row.get::<_, Option<usize>>(1)?.unwrap_or(0);
            ensure!(status < 4, "Ошибка истории HTTPS");
            let latency = row.get(2)?;
            bin.add(ts, status, latency);
            total.add(ts, status, latency);
        }
        if bin.last != 0 {
            rows.push(bin.point())
        }
        Ok(Charts {
            rows,
            counts: total.counts,
            samples: total.count,
            avg: total.avg(),
            peak: total.peak,
            bucket,
            ts: end,
        })
    }
    pub fn history(&self, name: &str, period: i64) -> Result<History> {
        let period = period.clamp(3600, YEAR);
        let since = now() - period;
        let mut series = Series::new(period);
        let mut st=self.0.prepare("SELECT ts,state,dns,tcp,tls,ttfb,ips,cause FROM samples WHERE name=? AND ts>=? AND ts<=? ORDER BY ts")?;
        let mut q = st.query(params![name, since, since + period])?;
        let mut changes = VecDeque::new();
        let mut outages = VecDeque::new();
        let (mut ips, mut cause, mut last) = (String::new(), String::new(), String::new());
        let mut down = None;
        let (mut up, mut total) = (0u64, 0u64);
        while let Some(r) = q.next()? {
            let ts = r.get::<_, i64>(0)?;
            let state = r.get_ref(1)?.as_str()?;
            let current = r.get_ref(6)?.as_str()?;
            let why = r.get_ref(7)?.as_str()?;
            if current != ips || why != cause || state != last {
                if changes.len() == 150 {
                    changes.pop_back();
                }
                changes.push_front(json!([ts, state, current, why]));
                ips = current.into();
                cause = why.into();
                last = state.into();
            }
            if state == "down" {
                down.get_or_insert(ts);
            } else if let Some(a) = down.take() {
                if outages.len() == 80 {
                    outages.pop_back();
                }
                outages.push_front(json!([a, ts]));
            }
            total += 1;
            if state == "up" {
                up += 1;
            }
            series.add(ts, state, [r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?]);
        }
        if let Some(a) = down {
            outages.push_front(json!([a, null]));
            outages.truncate(80);
        }
        series.flush();
        Ok(History {
            rows: series.rows,
            up,
            total,
            bucket: series.width,
            changes,
            outages,
        })
    }
    pub fn events_page(&self, before: i64) -> Result<Vec<Value>> {
        let mut st = self.0.prepare(
            "SELECT ts,name,body,rowid FROM events WHERE rowid<? ORDER BY rowid DESC LIMIT 80",
        )?;
        let rows = st.query_map([before], |r| {
            Ok(json!([
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?
            ]))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
    pub fn events(&self) -> Result<Vec<Value>> {
        self.events_page(i64::MAX)
    }
    pub fn network(&self, status: &str, a: &Test, b: &Test) -> Result<()> {
        self.0.execute(
            "INSERT OR REPLACE INTO line VALUES(?,?,?,?)",
            params![
                now(),
                status,
                a.ok().then_some(a.ms),
                b.ok().then_some(b.ms)
            ],
        )?;
        Ok(())
    }
    pub fn line(&self, period: i64) -> Result<Vec<LinePoint>> {
        let period = period.clamp(3600, YEAR);
        let mut series = Series::new(period);
        let mut st = self
            .0
            .prepare("SELECT ts,status,a,b FROM line WHERE ts>=? AND ts<=? ORDER BY ts")?;
        let end = now();
        let mut q = st.query(params![end - period, end])?;
        while let Some(r) = q.next()? {
            series.add(
                r.get(0)?,
                r.get_ref(1)?.as_str()?,
                [r.get(2)?, r.get(3)?, None, None],
            );
        }
        series.flush();
        Ok(series
            .rows
            .into_iter()
            .map(|(ts, state, a, b, _, _)| (ts, state, a, b))
            .collect())
    }
    // Keep the exact number of checks in every state. The existing "line"
    // series keeps the worst state per bucket, which would overcount outages.
    pub fn availability(&self, period: i64) -> Result<Value> {
        self.availability_at(period, now())
    }
    fn availability_at(&self, period: i64, end: i64) -> Result<Value> {
        let period = period.clamp(3600, YEAR);
        let n = match period {
            3600 => 60,    // 1 min
            86400 => 96,   // 15 min
            604800 => 84,  // 2 h
            2592000 => 90, // 8 h
            YEAR => 73,    // 5 days
            _ => 60,
        };
        let start = end - period;
        let mut bins = vec![[0_u32; 3]; n];
        let mut totals = [0_u32; 3];
        let mut stmt = self
            .0
            .prepare("SELECT ts,status FROM line WHERE ts>? AND ts<=? ORDER BY ts")?;
        let mut rows = stmt.query(params![start, end])?;
        while let Some(row) = rows.next()? {
            let state = match row.get_ref(1)?.as_str()? {
                "up" => 0,
                "partial" => 1,
                "down" => 2,
                _ => continue,
            };
            let ts: i64 = row.get(0)?;
            let i = ((ts - start - 1) * n as i64 / period) as usize;
            bins[i][state] += 1;
            totals[state] += 1;
        }
        Ok(json!({"start":start,"end":end,"bins":bins,"totals":totals}))
    }
    pub fn record_usage(
        &self,
        ts: i64,
        cpu: Option<f64>,
        ram: Option<u64>,
        disk: u64,
    ) -> Result<()> {
        self.0.execute(
            "INSERT OR REPLACE INTO app_usage(ts,cpu,ram,disk) VALUES(?,?,?,?)",
            params![ts, cpu, ram, disk],
        )?;
        Ok(())
    }
    pub fn usage(&self, period: i64) -> Result<Usage> {
        let period = period.clamp(3600, YEAR);
        let bucket = chart_bucket(period);
        let end = now();
        let mut stmt = self.0.prepare(
            "SELECT ts,cpu,ram,disk FROM app_usage WHERE ts BETWEEN ? AND ? ORDER BY ts",
        )?;
        let mut raw = stmt.query(params![end - period, end])?;
        let mut points = Vec::new();
        let mut total = UsageStats::default();
        let mut bin = UsageStats::default();
        let mut last = None;
        while let Some(row) = raw.next()? {
            let ts: i64 = row.get(0)?;
            if let Some(t) = last {
                if t / bucket != ts / bucket {
                    points.push(bin.point(t));
                    bin = UsageStats::default();
                }
            }
            let values = [row.get(1)?, row.get(2)?, row.get(3)?];
            bin.add(values);
            total.add(values);
            last = Some(ts);
        }
        if let Some(t) = last {
            points.push(bin.point(t));
        }
        Ok(Usage {
            rows: points,
            bucket,
            samples: total.count[2],
            avg: total.averages(),
            peak: total.max,
            ts: end,
        })
    }
    pub fn clean(&mut self, days: i64, at: i64) -> Result<()> {
        self.begin_cleanup(days, at)?.commit()?;
        Ok(())
    }

    // Keep the transaction open until the caller has persisted the new settings.
    pub fn begin_cleanup(&mut self, days: i64, at: i64) -> Result<rusqlite::Transaction<'_>> {
        ensure!((1..=365).contains(&days), "Срок хранения от 1 до 365 дней");
        let cutoff = at - days * 86_400;
        let tx = self.0.transaction()?;
        // Foreign keys remove the corresponding HTTPS results with their samples.
        for table in ["samples", "events", "line", "app_usage"] {
            tx.execute(&format!("DELETE FROM {table} WHERE ts < ?"), [cutoff])?;
        }
        // A paused domain can retain an expired result in the dashboard snapshot.
        tx.execute(
            "UPDATE sites SET last = NULL WHERE last IS NOT NULL AND
             CASE WHEN json_valid(last) THEN json_extract(last, '$.ts') END < ?",
            [cutoff],
        )?;
        Ok(tx)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persistent_groups_and_atomic_add() -> Result<()> {
        let mut db = Db::open(Path::new(":memory:"))?;
        db.create_group("  Работа  ")?;
        for name in ["", "  ", "РАБОТА", "test\nname", &"a".repeat(49)] {
            assert!(db.create_group(name).is_err());
        }
        let mut t = Target::from_name("a.example.org")?;
        t.group = "Old".into();
        assert!(db.add(vec![t.clone(), t.clone()]).is_err());
        assert_eq!(db.groups()?, vec!["Работа"]);
        db.add(vec![t.clone()])?;
        t.group = "Работа".into();
        db.update(t.clone(), None)?;
        db.delete(&t.name)?;
        assert_eq!(db.groups()?, vec!["Old", "Работа"]);
        Ok(())
    }

    #[test]
    fn availability_counts_all_observations_and_keeps_gaps() -> Result<()> {
        let db = Db::open(Path::new(":memory:"))?;
        let end = now();
        let empty = db.availability_at(3600, end)?;
        assert_eq!(empty["totals"], json!([0, 0, 0]));
        for (age, state) in [
            (3601, "down"),
            (3600, "up"),
            (3599, "up"),
            (3540, "partial"),
            (3539, "down"),
            (35, "up"),
            (12, "up"),
            (0, "down"),
            (-1, "down"),
        ] {
            db.0.execute(
                "INSERT INTO line(ts,status) VALUES(?,?)",
                params![end - age, state],
            )?;
        }
        let h = db.availability_at(3600, end)?;
        assert_eq!(h["totals"], json!([3, 1, 2]));
        assert_eq!(h["bins"][0], json!([1, 1, 0]));
        assert_eq!(h["bins"][1], json!([0, 0, 1]));
        assert_eq!(h["bins"][2], json!([0, 0, 0]));
        assert_eq!(h["bins"][59], json!([2, 0, 1]));
        for (period, n) in [(86400, 96), (604800, 84), (2592000, 90), (YEAR, 73)] {
            let a = db.availability_at(period, end)?;
            assert_eq!(a["totals"], json!([4, 1, 3]));
            assert_eq!(a["bins"].as_array().unwrap().len(), n);
        }
        Ok(())
    }
    #[test]
    fn small_cache_after_repeated_large_scans() -> Result<()> {
        let path = std::env::temp_dir().join(format!("dm-cache-{:016x}.db", rand::random::<u64>()));
        let writer = Db::open(&path)?;
        writer.0.execute(
            "WITH RECURSIVE seq(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM seq WHERE i<60000)
            INSERT INTO app_usage SELECT ?1-60*i,0.2,7000000,12000000 FROM seq",
            [now()],
        )?;
        drop(writer);
        // Measure each handle in isolation, including its page bookkeeping.
        for kib in [192, 96] {
            let db = if kib == 192 {
                Db::open(&path)?
            } else {
                Db::reader(&path)?
            };
            let actual: i32 = db.0.query_row("PRAGMA cache_size", [], |row| row.get(0))?;
            assert_eq!(actual, -kib);
            let mut first = 0;
            for i in 0..4 {
                let report = db.usage(YEAR)?;
                assert_eq!(report.samples, 60001);
                assert!(report.rows.len() <= 1461);
                let mut bytes = 0;
                let mut high = 0;
                // The connection stays alive and exclusively used by this test thread.
                let rc = unsafe {
                    rusqlite::ffi::sqlite3_db_status(
                        db.0.handle(),
                        rusqlite::ffi::SQLITE_DBSTATUS_CACHE_USED,
                        &mut bytes,
                        &mut high,
                        0,
                    )
                };
                assert_eq!(rc, rusqlite::ffi::SQLITE_OK);
                if i == 0 {
                    first = bytes;
                }
                assert!(bytes > 0 && bytes < (kib + 64) * 1024, "cache {bytes}");
                assert!(
                    bytes <= first + 16 * 1024,
                    "cache grew from {first} to {bytes}"
                );
                if i == 3 {
                    println!("cache {kib} KiB: first {first}, last {bytes} bytes");
                }
            }
        }
        std::fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn usage_stats_and_retention() -> Result<()> {
        let mut db = Db::open(Path::new(":memory:"))?;
        let end = now() - 2;
        db.record_usage(end - YEAR - 86400, Some(100.), Some(200), 500)?;
        db.record_usage(end - 120, None, None, 90)?;
        db.record_usage(end - 60, Some(2.), Some(12), 100)?;
        db.record_usage(end, Some(4.), Some(24), 110)?;
        db.clean(365, end)?;
        let stats = serde_json::to_value(db.usage(3600)?)?;
        assert_eq!(stats["samples"], 3);
        assert_eq!(stats["avg"], json!([3., 18., 100.]));
        assert_eq!(stats["peak"], json!([4., 24., 110.]));
        assert_eq!(stats["rows"][0][1], Value::Null);
        assert_eq!(
            db.0.query_row("SELECT COUNT(*) FROM app_usage", [], |r| r.get::<_, i64>(0))?,
            3
        );
        assert_eq!(serde_json::to_value(db.usage(YEAR)?)?["avg"], stats["avg"]);
        Ok(())
    }

    #[test]
    fn https_history_separate_from_general_state_and_ttfb() -> Result<()> {
        let mut db = Db::open(Path::new(":memory:"))?;
        let t = Target::from_name("example.org")?;
        db.add(vec![t.clone()])?;
        let mut s = Sample {
            state: "partial".into(),
            ts: now() - 500,
            ..Default::default()
        };
        let cfg = Settings::default();
        // Legacy latency with unknown protocol: never infer HTTPS from it.
        db.0.execute(
            "INSERT INTO samples(name,ts,state,ttfb) VALUES(?,?,'up',12)",
            params![t.name, s.ts],
        )?;
        for (a, b) in [
            ("ok", ""),
            ("fail", ""),
            ("fail", "ok"),
            ("warn", ""),
            ("", ""),
        ] {
            s.ts += 70;
            s.tests.clear();
            for (key, status) in [("https4", a), ("https6", b)] {
                if !status.is_empty() {
                    s.tests.insert(key.into(), Test::new(status, 20, "demo"));
                }
            }
            db.result(&t, &s, &cfg, false)?;
        }
        let h = serde_json::to_value(db.charts(&t.name, 3600)?)?;
        assert_eq!(h["counts"], json!([2, 1, 2, 1]));
        assert_eq!(h["samples"], 4);
        assert_eq!(h["avg"], 18);
        assert_eq!(h["peak"], 20);
        assert_eq!(h["rows"][2][1], Value::Null);
        assert_eq!(
            serde_json::to_value(db.charts(&t.name, YEAR)?)?["counts"],
            h["counts"]
        );
        db.delete(&t.name)?;
        assert_eq!(
            db.0.query_row("SELECT count(*) FROM https_results", [], |r| r
                .get::<_, usize>(0))?,
            0
        );
        Ok(())
    }
    #[test]
    fn yearly_retention_and_bounded_history() -> Result<()> {
        let mut db = Db::open(Path::new(":memory:"))?;
        let t = Target::from_name("example.org")?;
        db.add(vec![t.clone()])?;
        let end = now() - 10;
        db.0.execute("WITH RECURSIVE nums(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM nums WHERE n<105121)
        INSERT INTO samples SELECT 'example.org',?1-n*300, CASE WHEN n=211 THEN 'down' ELSE 'up' END,1,2,3,4,'','OK' FROM nums", [end])?;
        for age in [364, 366] {
            let ts = end - age * 86400;
            db.0.execute("INSERT INTO events VALUES(?, 'test', 'ok')", [ts])?;
            db.0.execute("INSERT INTO line VALUES(?, 'up',1,2)", [ts])?;
        }
        db.clean(365, end)?;
        let yearly = serde_json::to_value(db.charts(&t.name, YEAR)?)?;
        assert!(yearly["rows"].as_array().unwrap().len() <= 1461);
        assert_eq!(yearly["counts"], json!([105120, 0, 0, 0]));
        let h = serde_json::to_value(db.history(&t.name, YEAR)?)?;
        assert_eq!(h["total"], 105120);
        assert_eq!(h["up"], 105119);
        assert_eq!(h["outages"][0][0], end - 211 * 300);
        let rows = h["rows"].as_array().unwrap();
        assert!(rows.len() <= 1461);
        assert!(rows.iter().any(|row| row[1] == "down"));
        assert_eq!(db.events()?.len(), 1);
        assert_eq!(db.line(YEAR)?.len(), 1);
        assert_eq!(db.line(86400)?.len(), 0);
        Ok(())
    }
    #[test]
    fn mail_only_edit_preserves_schedule_and_rollback() -> Result<()> {
        let mut db = Db::open(Path::new(":memory:"))?;
        let mut t = Target::from_name("docs.example.org")?;
        db.add(vec![t.clone()])?;
        assert!(!db.update(t.clone(), Some(false))?);
        assert!(!db.outage_enabled(&t.name)?);
        t.interval = 600;
        assert!(db.update(t.clone(), None)?);
        assert!(!db.outage_enabled(&t.name)?);
        db.0.execute_batch(
            "CREATE TRIGGER reject_change BEFORE UPDATE ON outage_mail
            BEGIN SELECT RAISE(ABORT,'test failure'); END;",
        )?;
        let mut other = t.clone();
        other.group = "different".to_owned();
        assert!(db.update(other, Some(true)).is_err());
        assert_eq!(db.targets()?, vec![t.clone()]);
        assert!(!db.outage_enabled(&t.name)?);
        Ok(())
    }
    #[test]
    fn quiet_domain_preserves_checks_audit_and_other_notifications() -> Result<()> {
        let mut db = Db::open(Path::new(":memory:"))?;
        let a = Target::from_name("a.example.org")?;
        let b = Target::from_name("b.example.org")?;
        db.add(vec![a.clone(), b.clone()])?;
        assert!(db.outage_enabled(&a.name)?);
        let mut c = Settings {
            failures: 1,
            ..Default::default()
        };
        c.mail.ip_change = true;
        db.set_outage_mail(&a.name, false)?;
        let mut s = Sample {
            ts: now() - 60,
            state: "down".into(),
            cause: "DNS".into(),
            ips: vec!["1.1.1.1".parse()?],
            ..Default::default()
        };
        assert!(db.result(&a, &s, &c, false)?.is_empty());
        assert!(
            db.events()?
                .iter()
                .any(|row| row[1] == a.name && row[2].as_str().unwrap().starts_with("Сбой"))
        );
        let alerts = db.result(&b, &s, &c, false)?;
        assert_eq!(alerts[0].outage.as_ref(), Some(&b.name));
        s.ts += 1;
        s.state = "up".into();
        assert!(db.result(&a, &s, &c, false)?.is_empty());
        assert_eq!(db.result(&b, &s, &c, false)?.len(), 1);
        s.ts += 1;
        s.ips = vec!["8.8.8.8".parse()?];
        let change = db.result(&a, &s, &c, false)?;
        assert_eq!(change.len(), 1);
        assert!(change[0].outage.is_none());
        assert_eq!(
            serde_json::to_value(db.history(&a.name, 3600)?)?["total"],
            3
        );
        s.ts += 1;
        s.state = "down".into();
        assert!(db.result(&a, &s, &c, false)?.is_empty());
        db.set_outage_mail(&a.name, true)?;
        s.ts += 1;
        s.state = "up".into();
        assert!(db.result(&a, &s, &c, false)?.is_empty());
        s.ts += 1;
        s.state = "down".into();
        assert_eq!(db.result(&a, &s, &c, false)?.len(), 1);
        db.set_outage_mail(&a.name, false)?;
        db.delete(&a.name)?;
        db.add(vec![a.clone()])?;
        assert!(db.outage_enabled(&a.name)?);
        Ok(())
    }
    #[test]
    fn batching_recovery_threshold() -> Result<()> {
        let mut db = Db::open(Path::new(":memory:"))?;
        let t = Target::from_name("example.com")?;
        let c = Settings::default();
        db.add(vec![t.clone()])?;
        assert!(
            db.add(vec![Target::from_name("test.org")?, t.clone()])
                .is_err()
        );
        assert_eq!(db.targets()?.len(), 1);
        let mut s = Sample {
            ts: now() - 10,
            state: "down".into(),
            ..Default::default()
        };
        for i in 0..4 {
            s.ts += 1;
            assert_eq!(db.result(&t, &s, &c, false)?.len(), usize::from(i == 2));
        }
        s.ts += 1;
        s.state = "up".into();
        assert_eq!(db.result(&t, &s, &c, false)?.len(), 1);
        assert_eq!(
            serde_json::to_value(db.history(&t.name, 3600)?)?["rows"]
                .as_array()
                .unwrap()
                .len(),
            5
        );
        db.delete(&t.name)?;
        assert!(db.targets()?.is_empty());
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/rust/db.rs"]
mod regression;
