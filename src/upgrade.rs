use crate::{
    engine::State,
    model::{now, save_private},
    release::*,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Mutex, time::Duration};
use tokio::sync::Semaphore;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO: &str = "Demetrius98/keenetic-domain-monitor";
const SETTINGS: &str = "upgrades.json";

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct Policy {
    mode: String,
    hours: u32,
    channel: String,
    start: u16,
    end: u16,
    email: bool,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: "confirm".into(),
            hours: 6,
            channel: "stable".into(),
            start: 180,
            end: 300,
            email: true,
        }
    }
}
impl Policy {
    fn valid(&self) -> bool {
        matches!(self.mode.as_str(), "off" | "confirm" | "auto")
            && matches!(self.hours, 1 | 6 | 12 | 24)
            && matches!(self.channel.as_str(), "stable" | "beta")
            && self.start < 1440
            && self.end < 1440
    }
    fn automatic(&self, ts: i64, utc: i64) -> bool {
        let m = (ts / 60 + utc * 60).rem_euclid(1440) as u16;
        self.mode == "auto"
            && if self.start < self.end {
                m >= self.start && m < self.end
            } else {
                m >= self.start || m < self.end
            }
    }
}
#[derive(Clone, Serialize, Deserialize, Debug)]
struct Candidate {
    version: String,
    size: u64,
    notes: String,
    bin: u64,
    sig: u64,
}
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Store {
    policy: Policy,
    checked: i64,
    error: String,
    latest: Option<Candidate>,
    history: Vec<(i64, String)>,
    seen: u64,
    last_try: i64,
    notified: String,
}
impl Store {
    fn save(&self, dir: &Path) -> Result<()> {
        save_private(&dir.join(SETTINGS), &serde_json::to_vec(self)?)
            .context("Не удалось сохранить параметры обновлений")
    }
    fn record(&mut self, s: &str) {
        self.history.insert(0, (now(), s.to_owned()));
        self.history.truncate(40)
    }
    fn due(&self) -> bool {
        self.policy.mode != "off"
            && (self.checked > now() + 60
                || now() - self.checked >= i64::from(self.policy.hours) * 3600)
    }
    fn newer(&self) -> Option<&Candidate> {
        self.latest
            .as_ref()
            .filter(|x| version(&x.version) > version(VERSION))
    }
}
pub struct Manager {
    store: Mutex<Store>,
    gate: Semaphore,
}
fn installer(a: &State) -> Option<Report> {
    if a.test_mode || a.dir != Path::new(DATA) || !Path::new(KEY).is_file() {
        return None;
    }
    // A stale status file must never be mistaken for a running installer.
    let lock = fs::File::open(Path::new(CONTROL).join("running")).ok()?;
    if !matches!(
        lock.try_lock_shared(),
        Err(std::fs::TryLockError::WouldBlock)
    ) {
        return None;
    }
    report(Path::new(CONTROL))
}
impl Manager {
    pub fn open(dir: &Path) -> Result<Self> {
        let file = dir.join(SETTINGS);
        let store = if file.is_file() {
            // An unreadable optional config must not prevent monitoring or enable unattended installs.
            fs::read(file)
                .ok()
                .and_then(|b| serde_json::from_slice::<Store>(&b).ok())
                .filter(|s| s.policy.valid())
                .unwrap_or_else(|| Store {
                    error: "Параметры обновлений повреждены. Сохраните заново.".into(),
                    ..Default::default()
                })
        } else {
            Store::default()
        };
        Ok(Self {
            store: Mutex::new(store),
            gate: Semaphore::new(1),
        })
    }
    pub fn view(&self, a: &State) -> Value {
        let r = installer(a);
        let s = self.store.lock().unwrap();
        let busy = self.gate.available_permits() == 0 || a.dir.join("dm-request").exists();
        let next = if s.policy.mode == "off" {
            None
        } else {
            Some(s.checked + i64::from(s.policy.hours) * 3600)
        };
        json!({"current":VERSION,"policy":s.policy,"checked":s.checked,"next":next,
 "error":s.error,"latest":s.latest,"available":s.newer().is_some(),"history":s.history,"busy":busy,
 "installer":r.is_some(),"previous":r.as_ref().map(|r|&r.previous),"blocked":r.as_ref().map(|r|&r.blocked)})
    }
}
fn publish(a: &State, text: &str, email: bool) {
    let _ = a.db.lock().unwrap().event("Обновления", text);
    if email {
        a.alert(format!("Обновления Domain Monitor\n{text}"))
    }
    a.notify()
}
fn asset(row: &Value, name: &str, limit: usize) -> Option<(u64, u64)> {
    let item = row
        .get("assets")?
        .as_array()?
        .iter()
        .find(|x| x["name"] == name && x["state"] == "uploaded")?;
    let size = item["size"].as_u64()?;
    (size > 0 && size <= limit as u64).then_some((item["id"].as_u64()?, size))
}
fn choose(releases: &[Value], channel: &str) -> Option<Candidate> {
    releases
        .iter()
        .filter_map(|row| {
            if row["draft"] != false {
                return None;
            }
            let ver = row["tag_name"].as_str()?.strip_prefix('v')?;
            version(ver)?;
            let beta = ver.contains("-beta.");
            if row["prerelease"].as_bool()? != beta || beta && channel != "beta" {
                return None;
            }
            let (bin, size) = asset(row, BINARY, LIMIT)?;
            let (sig, 64) = asset(row, SIG, 64)? else {
                return None;
            };
            Some(Candidate {
                version: ver.into(),
                size,
                bin,
                sig,
                notes: row["body"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .take(2400)
                    .collect(),
            })
        })
        .max_by_key(|x| version(&x.version))
}

// Only follow redirects to GitHub release asset hosts.
async fn github(path: &str, limit: usize) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(90))
        .connect_timeout(Duration::from_secs(10))
        .user_agent("Keenetic-Domain-Monitor")
        .build()?;
    let network = || anyhow::anyhow!("Нет связи с GitHub. Проверьте интернет и время на роутере");
    let asset = path.starts_with("assets/");
    let mut r = client
        .get(format!(
            "https://api.github.com/repos/{REPO}/releases{sep}{path}",
            sep = if asset { "/" } else { "" }
        ))
        .header(
            "Accept",
            if asset {
                "application/octet-stream"
            } else {
                "application/vnd.github+json"
            },
        )
        .send()
        .await
        .map_err(|_| network())?;
    if asset && r.status().is_redirection() {
        let u = r
            .headers()
            .get("location")
            .and_then(|s| s.to_str().ok())
            .and_then(|v| url::Url::parse(v).ok())
            .context("Не получена ссылка на сборку")?;
        ensure!(
            u.scheme() == "https"
                && u.port().is_none()
                && u.username().is_empty()
                && u.password().is_none()
                && matches!(
                    u.host_str(),
                    Some(
                        "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                            | "github-releases.githubusercontent.com"
                    )
                ),
            "Неизвестный адрес загрузки GitHub"
        );
        r = client.get(u).send().await.map_err(|_| network())?
    }
    match r.status().as_u16() {
        200 => (),
        401 | 403 | 404 => {
            bail!("GitHub не дал доступ. Проверьте доступность релиза и лимит запросов")
        }
        code => bail!("GitHub вернул HTTP {code}"),
    }
    let mut body = Vec::new();
    while let Some(b) = r.chunk().await.map_err(|_| network())? {
        ensure!(
            body.len() + b.len() <= limit,
            "Слишком большой ответ GitHub"
        );
        body.extend_from_slice(&b)
    }
    Ok(body)
}
async fn fetch(s: &Store) -> Result<Option<Candidate>> {
    let body = github("?per_page=50", 2 * 1024 * 1024).await?;
    let rows: Vec<Value> =
        serde_json::from_slice(&body).context("Ошибка формата релизов GitHub")?;
    Ok(choose(&rows, &s.policy.channel))
}
fn commit(a: &State, s: Store) -> Result<()> {
    s.save(&a.dir)?;
    *a.upgrades.store.lock().unwrap() = s;
    a.notify();
    Ok(())
}
fn submit(a: &State, to: &str, rollback: bool) -> Result<()> {
    ensure!(
        installer(a).is_some_and(|r| r.version == VERSION),
        "Служба установки не готова. Проверьте версию и запуск"
    );
    let job = Job {
        id: rand::random::<u64>().max(1),
        from: VERSION.into(),
        to: to.into(),
        rollback,
    };
    save_private(&a.dir.join("dm-request"), &serde_json::to_vec(&job)?)?;
    a.notify();
    Ok(())
}
async fn install(a: &State, c: &Candidate) -> Result<()> {
    ensure!(installer(a).is_some(), "Служба установки недоступна");
    let sig = github(&format!("assets/{}", c.sig), 64).await?;
    let bytes = github(&format!("assets/{}", c.bin), LIMIT).await?;
    ensure!(bytes.len() as u64 == c.size, "Неверный размер загрузки");
    verify(&fs::read(KEY)?, &c.version, &bytes, &sig)?;
    ensure!(installer(a).is_some(), "Служба установки недоступна");
    save_private(&a.dir.join(BINARY), &bytes)?;
    save_private(&a.dir.join(SIG), &sig)?;
    submit(a, &c.version, false)
}
fn idle(a: &State) -> bool {
    !a.dir.join("dm-request").exists()
}
fn save_policy(a: &State, mut s: Store, v: &Value) -> Result<()> {
    let p: Policy =
        serde_json::from_value(v["policy"].clone()).context("Проверьте поля обновлений")?;
    ensure!(p.valid(), "Проверьте режим, расписание и канал");
    if p.channel != s.policy.channel {
        s.checked = 0;
        s.latest = None;
        s.error.clear();
        s.notified.clear();
        s.last_try = 0;
    }
    s.policy = p;
    s.record("Параметры обновлений сохранены");
    commit(a, s)
}

fn record_report(a: &State, s: &mut Store, r: &Report) -> Result<()> {
    if r.id != 0 && s.seen != r.id {
        s.seen = r.id;
        s.record(&r.message);
        s.error.clear();
        s.last_try = 0;
        if r.version == VERSION && s.latest.as_ref().is_some_and(|c| c.version == VERSION) {
            s.notified.clear()
        }
        commit(a, s.clone())?;
        publish(a, &r.message, s.policy.email);
    }
    Ok(())
}
async fn run(a: &State, action: &str, v: &Value) -> Result<()> {
    let _guard = a
        .upgrades
        .gate
        .try_acquire()
        .map_err(|_| anyhow::anyhow!("Обновление уже выполняется"))?;
    ensure!(idle(a), "Дождитесь окончания установки");
    let mut s = a.upgrades.store.lock().unwrap().clone();
    let r = installer(a);
    if let Some(r) = &r {
        record_report(a, &mut s, r)?
    }
    if action == "upgrade_config" {
        return save_policy(a, s, v);
    }
    ensure!(
        !a.test_mode,
        "В режиме предпросмотра доступно только сохранение настроек"
    );
    if action == "upgrade_rollback" {
        let r = r.context("Служба установки недоступна")?;
        ensure!(
            !r.previous.is_empty() && v["version"] == r.previous,
            "Нет такой резервной версии"
        );
        return submit(a, &r.previous, true);
    }
    let auto = action == "tick";
    let manual = action == "upgrade_install";
    if manual {
        ensure!(
            now() - s.last_try >= 60,
            "Повторная установка доступна через минуту"
        );
        ensure!(
            s.newer().is_some_and(|c| v["version"] == c.version),
            "Сначала проверьте обновления"
        )
    }
    let can_auto = |s: &Store| {
        s.policy.automatic(now(), a.settings().utc)
            && now() - s.last_try >= 3600
            && r.as_ref().is_some_and(|r| {
                r.version == VERSION && s.newer().is_some_and(|c| r.blocked != c.version)
            })
    };
    if !auto || s.due() || (can_auto(&s) && s.error.is_empty() && now() - s.checked > 120) {
        if !auto {
            ensure!(
                now() - s.checked >= 30 || manual,
                "Повторная проверка возможна через 30 секунд"
            )
        }
        let fresh = fetch(&s).await;
        s.checked = now();
        match fresh {
            Err(e) => {
                let msg = e.to_string();
                let changed = msg != s.error;
                s.error = msg.clone();
                if changed {
                    s.record(&msg)
                }
                commit(a, s.clone())?;
                if changed {
                    publish(a, &msg, s.policy.email)
                }
                bail!("{msg}")
            }
            Ok(c) => {
                s.latest = c;
                s.error.clear();
                let text = match s.newer() {
                    Some(c) => format!("Доступна версия {}", c.version),
                    None if s.latest.is_none() => {
                        "Для этого канала пока нет готовых релизов".into()
                    }
                    None => "Установлена актуальная версия".into(),
                };
                let tell = s.newer().is_some_and(|c| s.notified != c.version);
                if let Some(c) = s.newer() {
                    s.notified = c.version.clone()
                }
                if tell || !auto {
                    s.record(&text)
                }
                commit(a, s.clone())?;
                if tell {
                    publish(a, &text, s.policy.email)
                }
            }
        }
    }
    if manual || auto && s.error.is_empty() && can_auto(&s) {
        let c = s.newer().context("Нет новой версии")?.clone();
        ensure!(
            !manual || v["version"] == c.version,
            "Вышла другая версия. Подтвердите её отдельно"
        );
        s.last_try = now();
        commit(a, s.clone())?;
        if let Err(e) = install(a, &c).await {
            let msg = format!("Установка {} отменена. {e}", c.version);
            s.error = msg.clone();
            s.record(&msg);
            commit(a, s.clone())?;
            publish(a, &msg, s.policy.email);
            bail!("{msg}")
        }
    }
    Ok(())
}
pub async fn handle(a: &State, v: &Value) -> Result<Value> {
    let result = run(a, v["action"].as_str().unwrap_or(""), v).await;
    a.notify();
    result?;
    Ok(json!({"ok":true}))
}
pub async fn worker(a: State) {
    loop {
        tokio::time::sleep(Duration::from_secs(15)).await;
        if idle(&a) && a.upgrades.gate.available_permits() != 0 {
            let _ = run(&a, "tick", &Value::Null).await;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "Reads the public GitHub release list"]
    async fn public_release_list() -> Result<()> {
        let release = fetch(&Store::default()).await?;
        println!(
            "GitHub Releases OK. Latest stable: {:?}",
            release.map(|r| r.version)
        );
        Ok(())
    }
    #[test]
    fn window_and_modes() {
        let mut p = Policy::default();
        assert!(p.valid());
        assert!(!p.automatic(0, 3));
        p.mode = "auto".into();
        assert!(p.automatic(0, 3));
        assert!(!p.automatic(7200, 3));
        p.start = 1380;
        p.end = 90;
        assert!(p.automatic(0, -1));
        assert!(p.automatic(0, 1));
        assert!(!p.automatic(0, 2));
        p.start = p.end;
        assert!(p.automatic(0, 12));
        p.mode = "off".into();
        assert!(!p.automatic(0, 12));
        p.hours = 2;
        assert!(!p.valid())
    }
    #[test]
    fn skip_incomplete_releases_and_drafts() {
        let make = |tag: &str, beta: bool, draft: bool| {
            json!({"tag_name":tag,"draft":draft,"prerelease":beta,"assets":[
 {"name":BINARY,"size":345,"state":"uploaded","id":1},{"name":SIG,"size":64,"state":"uploaded","id":2}]})
        };
        let mut rows = vec![
            make("v1.0.1", false, false),
            make("v1.4.0-beta.2", true, false),
            make("v1.5.0", false, true),
            make("v1.4.1", false, false),
            make("v3.0.0", true, false),
        ];
        rows[3]["assets"][1]["size"] = json!(32);
        assert_eq!(choose(&rows, "stable").unwrap().version, "1.0.1");
        assert_eq!(choose(&rows, "beta").unwrap().version, "1.4.0-beta.2");
    }
}
