use crate::{
    db::{Db, Notice},
    model::*,
    probe,
};
use anyhow::{Result, ensure};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    transport::smtp::authentication::Credentials,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, mpsc};

#[derive(Default)]
pub struct Queue {
    pub running: BTreeSet<String>,
    pub requested: BTreeSet<String>,
    pub due: HashMap<String, i64>,
    pub manual: HashMap<String, i64>,
}
impl Queue {
    fn finish(&mut self, name: &str, due: i64) {
        self.running.remove(name);
        // A delete or edit can invalidate the schedule while a check runs.
        if let Some(slot) = self.due.get_mut(name) {
            *slot = due;
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Peer {
    pub ip: IpAddr,
    pub via_proxy: bool,
}
pub struct App {
    pub dir: PathBuf,
    pub db: Mutex<Db>,
    pub cfg: Mutex<Settings>,
    pub queue: Mutex<Queue>,
    pub account: Mutex<Account>,
    pub reader: std::sync::Arc<tokio::sync::Semaphore>,
    pub sessions: Mutex<HashMap<String, (Peer, i64)>>,
    pub failed: Mutex<HashMap<Peer, Vec<i64>>>,
    pub login_gate: tokio::sync::Semaphore,
    pub changes: broadcast::Sender<()>,
    pub email: mpsc::Sender<Notice>,
    pub net: Mutex<Value>,
    pub resources: Mutex<Value>,
    pub tls_port: u16,
    pub lan: IpAddr,
    pub test_mode: bool,
    pub upgrades: crate::upgrade::Manager,
    pub testing: tokio::sync::Semaphore,
}
pub type State = Arc<App>;
impl App {
    pub fn settings(&self) -> Settings {
        self.cfg.lock().unwrap().clone()
    }
    pub fn persist_settings(&self, settings: &Settings) -> Result<()> {
        save_private(
            &self.dir.join("config.toml"),
            toml::to_string_pretty(settings)?.as_bytes(),
        )
    }

    pub fn maintain_history(&self, at: i64, hourly: bool) -> Result<()> {
        // Serialize cancellation and cleanup, including at the deadline.
        let mut cfg = self.cfg.lock().unwrap();
        let due = cfg.retention_grace.is_some_and(|g| at >= g.apply_at);
        if !due {
            if hourly {
                self.db.lock().unwrap().clean(cfg.active_days(), at)?;
            }
            return Ok(());
        }
        let mut db = self.db.lock().unwrap();
        let tx = db.begin_cleanup(cfg.days, at)?;
        let mut applied = cfg.clone();
        applied.retention_grace = None;
        self.persist_settings(&applied)?;
        if let Err(e) = tx.commit() {
            self.persist_settings(&cfg)?;
            return Err(e.into());
        }
        *cfg = applied;
        self.notify();
        Ok(())
    }

    pub fn notify(&self) {
        let _ = self.changes.send(());
    }
    pub fn down(&self) -> bool {
        self.net.lock().unwrap()["status"] == "down"
    }
    pub fn alert(&self, body: impl Into<Notice>) {
        if self.cfg.lock().unwrap().mail.enabled && self.email.try_send(body.into()).is_err() {
            let _ = self
                .db
                .lock()
                .unwrap()
                .event("Почта", "Очередь уведомлений заполнена");
        }
    }
    pub fn error(&self, e: anyhow::Error) {
        eprintln!("{}: {}", now(), e);
    }
}
pub async fn deliver(c: &Mail, body: &str) -> Result<()> {
    ensure!(
        !c.password.is_empty() && !c.host.is_empty(),
        "Не заполнены параметры SMTP"
    );
    let host = domain(&c.host)?;
    let msg = message(c, body)?;
    let mailer = transport(c, &host)?;
    tokio::time::timeout(Duration::from_secs(25), mailer.send(msg)).await??;
    Ok(())
}
fn message(c: &Mail, body: &str) -> Result<Message> {
    let from = c.from.parse::<lettre::Address>()?;
    let to = c.to.parse::<lettre::Address>()?;
    let msg = Message::builder()
        .from(lettre::message::Mailbox::new(
            (!c.sender_name.trim().is_empty()).then(|| c.sender_name.trim().to_owned()),
            from,
        ))
        .to(to.into())
        .subject(format!(
            "Keenetic · {}",
            body.lines()
                .next()
                .unwrap_or("Мониторинг")
                .chars()
                .take(80)
                .collect::<String>()
        ))
        .body(body.to_owned())?;
    Ok(msg)
}
fn transport(c: &Mail, host: &str) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
    let builder = if c.port == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::relay(host)?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)?
    };
    let user = if c.login.is_empty() {
        &c.from
    } else {
        &c.login
    };
    let mailer = builder
        .port(c.port)
        .credentials(Credentials::new(user.clone(), c.password.clone()))
        .timeout(Some(Duration::from_secs(12)))
        .build();
    Ok(mailer)
}
fn mail_body(db: &Db, batch: &[Notice]) -> String {
    batch
        .iter()
        .filter(|n| {
            n.outage
                .as_deref()
                .is_none_or(|name| db.outage_enabled(name).unwrap_or(false))
        })
        .map(|n| n.text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n")
}
pub async fn mailer(app: State, rx: mpsc::Receiver<Notice>) {
    send_batches(app, rx, deliver).await
}
async fn send_batches(
    app: State,
    mut rx: mpsc::Receiver<Notice>,
    send: impl AsyncFn(&Mail, &str) -> Result<()>,
) {
    while let Some(first) = rx.recv().await {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut batch = vec![first];
        while let Ok(note) = rx.try_recv() {
            batch.push(note)
        }
        for n in 0..3 {
            let cfg = app.settings();
            if !cfg.mail.enabled {
                break;
            }
            // Recheck the preference before each attempt, including SMTP retries.
            let body = mail_body(&app.db.lock().unwrap(), &batch);
            if body.is_empty() {
                break;
            }
            let ok = send(&cfg.mail, &body).await.is_ok();
            if ok || n == 2 {
                let _ = app.db.lock().unwrap().event(
                    "Почта",
                    if ok {
                        "Уведомление отправлено"
                    } else {
                        "Ошибка отправки. Проверьте SMTP, пароль приложения и сеть"
                    },
                );
                app.notify();
                break;
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }
}
pub async fn internet(app: State) {
    monitor_connection(app, probe::internet).await
}
async fn monitor_connection(app: State, check: impl AsyncFn() -> [Test; 2]) {
    let mut lost = 0;
    let mut alert = app.db.lock().unwrap().flag("outage") == "1";
    loop {
        let [a, b] = check().await;
        let status = match (a.ok(), b.ok()) {
            (true, true) => "up",
            (false, false) => "down",
            _ => "partial",
        };
        if status == "down" {
            lost += 1
        } else {
            lost = 0
        }
        *app.net.lock().unwrap() = json!({"status":status,"ts":now(),"points":[a,b],"fail":lost});
        {
            let db = app.db.lock().unwrap();
            let _ = db.network(status, &a, &b);
        }
        if lost >= app.settings().failures && !alert {
            let mut db_note = "Нет ответа от обеих контрольных точек интернета".to_owned();
            {
                let db = app.db.lock().unwrap();
                let _ = db.event("Интернет", &db_note);
                let _ = db.mark("outage", "1");
            }
            alert = true;
            db_note.push_str(". Уведомления по отдельным доменам приостановлены.");
            app.alert(db_note)
        } else if alert && status != "down" {
            alert = false;
            {
                let db = app.db.lock().unwrap();
                let _ = db.event("Интернет", "Связь восстановлена");
                let _ = db.mark("outage", "0");
            }
            app.alert("Связь с интернетом восстановлена".to_owned());
        }
        app.notify();
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}
pub fn cpu_ram() -> (f64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let f = stat
        .rsplit_once(") ")
        .map(|x| x.1)
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>();
    let val = |i| {
        f.get(i)
            .and_then(|s: &&str| s.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
    ((val(11) + val(12)) as f64 / ticks, val(21) * page)
}
pub async fn metrics(app: State) {
    let start = Instant::now();
    let mut prev = (cpu_ram().0, Instant::now());
    let mut history_start = prev;
    let mut recorded = 0;
    let mut i: u64 = 0;
    loop {
        let (cpu, ram) = cpu_ram();
        let sec = prev.1.elapsed().as_secs_f64().max(0.1);
        let pct = ((cpu - prev.0).max(0.) / sec * 10000.).round() / 100.;
        prev = (cpu, Instant::now());
        let mut disk = std::fs::metadata(std::env::current_exe().unwrap_or_default())
            .map(|x| x.len())
            .unwrap_or(0);
        if let Ok(dir) = std::fs::read_dir(&app.dir) {
            for e in dir.flatten() {
                disk += e.metadata().map(|x| x.len()).unwrap_or(0)
            }
        }
        let ts = now();
        let has_proc = cfg!(target_os = "linux") && ram > 0;
        // First reading after 10s, then once per minute. Use total CPU time
        // across the interval so short bursts between samples are included.
        let sample = i % 6 == 1;
        if sample {
            let elapsed = history_start.1.elapsed().as_secs_f64().max(0.1);
            let usage = (cpu - history_start.0).max(0.) * 100. / elapsed;
            history_start = prev;
            let result = app.db.lock().unwrap().record_usage(
                ts,
                has_proc.then_some(usage),
                has_proc.then_some(ram),
                disk,
            );
            match result {
                Ok(()) => recorded = ts,
                Err(e) => app.error(e),
            }
        }
        *app.resources.lock().unwrap() = json!({"ts":ts,"recorded":recorded,"cpu":pct,"ram":ram,"disk":disk,"uptime":start.elapsed().as_secs(),"proc":has_proc});
        if sample {
            crate::web::prune_attempts(&mut app.failed.lock().unwrap(), ts);
            app.sessions.lock().unwrap().retain(|_, v| v.1 > ts);
            app.queue
                .lock()
                .unwrap()
                .manual
                .retain(|_, last| ts - *last < 15);
            app.notify()
        }
        // Check deadlines at startup and once a minute. Full maintenance stays hourly.
        if i % 6 == 0
            && let Err(e) = app.maintain_history(ts, i % 360 == 0)
        {
            app.error(e)
        }
        i += 1;
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}
fn daily(app: &State, c: &Settings, stamp: i64) {
    if !(c.mail.enabled && c.mail.daily) || stamp.rem_euclid(86400) / 3600 != 9 {
        return;
    }
    let key = (stamp / 86400).to_string();
    let mut body = String::from("Ежедневная сводка за 24 часа\n");
    {
        let db = app.db.lock().unwrap();
        if db.flag("daily") == key {
            return;
        }
        if let Ok(targets) = db.targets() {
            for target in targets {
                if let Ok((n, ok)) = db.daily_counts(&target.name) {
                    body.push_str(&format!(
                        "\n{} · {} из {} проверок успешны",
                        target.name, ok, n
                    ));
                }
            }
        }
        let _ = db.mark("daily", &key);
    }
    app.alert(body);
}
pub async fn scheduler(app: State) {
    schedule(app, |a, t, c, time| check_target(a, t, c, time, probe::run)).await
}

async fn schedule<F: Future<Output = ()> + Send + 'static>(
    app: State,
    job: fn(State, Target, Settings, i64) -> F,
) {
    let mut last = 0;
    let mut targets = vec![];
    let mut changed = app.changes.subscribe();
    loop {
        let time = now();
        let cfg = app.settings();
        let local = time + cfg.utc * 3600;
        if time - last >= 30 || last == 0 || !changed.is_empty() {
            last = time;
            while changed.try_recv().is_ok() {}
            let db = app.db.lock().unwrap();
            targets = db.targets().unwrap_or_default();
            let mut q = app.queue.lock().unwrap();
            for t in &targets {
                q.due
                    .entry(t.name.clone())
                    .or_insert_with(|| db.latest(t).map_or(0, |s| s.ts + t.every(&cfg)));
            }
        }
        daily(&app, &cfg, local);
        let mut start = vec![];
        {
            let mut q = app.queue.lock().unwrap();
            let m = (local.rem_euclid(86400) / 60) as u16;
            for urgent in [true, false] {
                for t in &targets {
                    if q.running.len() >= cfg.parallel {
                        break;
                    }
                    if q.running.contains(&t.name) || q.requested.contains(&t.name) != urgent {
                        continue;
                    }
                    if !urgent && (!t.active(m) || q.due.get(&t.name).is_some_and(|v| *v > time)) {
                        continue;
                    }
                    q.requested.remove(&t.name);
                    q.running.insert(t.name.clone());
                    start.push(t.clone());
                }
            }
        }
        if !start.is_empty() {
            app.notify()
        }
        for t in start {
            tokio::spawn(job(app.clone(), t, cfg.clone(), time));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn check_target(
    a: State,
    t: Target,
    c: Settings,
    time: i64,
    check: impl AsyncFn(&Target, &Settings, bool) -> Sample,
) {
    let sample = check(&t, &c, !a.down()).await;
    let offline = a.down();
    let notifications = a.db.lock().unwrap().result(&t, &sample, &c, offline);
    match notifications {
        Ok(notes) => {
            for s in notes {
                a.alert(s)
            }
        }
        Err(e) => a.error(e),
    }
    {
        let mut q = a.queue.lock().unwrap();
        q.finish(&t.name, (time + t.every(&c)).max(now() + 2));
    }
    a.notify();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completing_a_check_does_not_restore_a_deleted_schedule() {
        let mut q = Queue::default();
        for i in 0..1000 {
            let name = format!("site{i}.example");
            q.running.insert(name.clone());
            q.finish(&name, 123);
        }
        assert!(q.running.is_empty() && q.due.is_empty());
        q.due.insert("kept.example".into(), 1);
        q.finish("kept.example", 123);
        assert_eq!(q.due["kept.example"], 123);
    }
    #[test]
    fn disabled_domains_are_removed_from_pending_mail() -> Result<()> {
        let mut db = Db::open(std::path::Path::new(":memory:"))?;
        let t = Target::from_name("a.example.org")?;
        db.add(vec![t.clone()])?;
        let batch = [
            Notice {
                text: "Outage".into(),
                outage: Some(t.name.clone()),
            },
            Notice::from("Other message".to_string()),
        ];
        assert_eq!(mail_body(&db, &batch), "Outage\n\nOther message");
        db.set_outage_mail(&t.name, false)?;
        assert_eq!(mail_body(&db, &batch), "Other message");
        assert!(mail_body(&db, &batch[..1]).is_empty());
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/rust/engine.rs"]
mod regression;
