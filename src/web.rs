use crate::{engine::*, model::*};
use anyhow::{Result, ensure};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::State as Shared,
    http::{HeaderMap, Request, StatusCode, header},
    middleware::{self, Next},
    response::{
        Html, IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::{get, post},
};
use futures::StreamExt;
use rand::{Rng, distributions::Alphanumeric};
use serde_json::{Value, json};
use std::{convert::Infallible, net::IpAddr, time::Duration};
use tokio_stream::wrappers::BroadcastStream;
pub fn routes(a: State) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../static/index.html")) }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [("Content-Type", "text/css")],
                    include_str!("../static/app.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [("Content-Type", "text/javascript")],
                    include_str!("../static/app.js"),
                )
            }),
        )
        .route(
            "/plot.js",
            get(|| async {
                (
                    [("Content-Type", "text/javascript")],
                    include_str!("../static/uPlot.iife.min.js"),
                )
            }),
        )
        .route(
            "/plot.css",
            get(|| async {
                (
                    [("Content-Type", "text/css")],
                    include_str!("../static/uPlot.min.css"),
                )
            }),
        )
        .route(
            "/health",
            get(
                |Shared(a): Shared<State>, Extension(peer): Extension<Peer>| async move {
                    if peer.via_proxy || !peer.ip.is_loopback() {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    if a.db
                        .lock()
                        .unwrap()
                        .0
                        .query_row("SELECT count(*) FROM sites", [], |r| r.get::<_, i64>(0))
                        .is_err()
                    {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    env!("CARGO_PKG_VERSION").into_response()
                },
            ),
        )
        .route("/login", post(login))
        .route("/api", post(api))
        .route("/updates", get(sse))
        .layer(axum::extract::DefaultBodyLimit::max(64000))
        .layer(middleware::from_fn_with_state(a.clone(), guard))
        .with_state(a)
}
#[derive(Clone)]
pub struct KeenDns {
    pub name: std::sync::Arc<str>,
    pub port: u16,
}
impl KeenDns {
    fn allowed(&self, ip: IpAddr, host: &str) -> bool {
        // Keenetic can preserve the external Host or rewrite it for the upstream.
        ip.is_loopback()
            && (host.eq_ignore_ascii_case(&self.name)
                || host.eq_ignore_ascii_case(&format!("{}:443", self.name))
                || host == format!("127.0.0.1:{}", self.port)
                || host == format!("localhost:{}", self.port))
    }
}
impl Peer {
    fn cookie(self) -> &'static str {
        if self.via_proxy {
            "__Host-kdm="
        } else {
            "dm_session="
        }
    }
    fn secure(self) -> &'static str {
        if self.via_proxy || !self.ip.is_loopback() {
            "; Secure"
        } else {
            ""
        }
    }
}
fn token(h: &HeaderMap, peer: Peer) -> &str {
    h.get(header::COOKIE)
        .and_then(|c| c.to_str().ok())
        .unwrap_or("")
        .split(';')
        .find_map(|s| s.trim().strip_prefix(peer.cookie()))
        .unwrap_or("")
}
fn valid(a: &State, ip: Peer, id: &str) -> bool {
    a.sessions
        .lock()
        .unwrap()
        .get(id)
        .is_some_and(|(src, exp)| ip == *src && *exp > now())
}
async fn guard(
    Shared(a): Shared<State>,
    Extension(ip): Extension<IpAddr>,
    mut r: Request<Body>,
    next: Next,
) -> Response {
    let h = r.headers();
    let host = h
        .get(header::HOST)
        .and_then(|x| x.to_str().ok())
        .or_else(|| r.uri().authority().map(|x| x.as_str()))
        .unwrap_or("");
    let proxy = r.extensions().get::<KeenDns>();
    let peer = Peer {
        ip,
        via_proxy: proxy.is_some(),
    };
    let host_ok = if let Some(p) = proxy {
        p.allowed(ip, host)
    } else if ip.is_loopback() {
        host.split_once(':').is_some_and(|(n, port)| {
            matches!(n, "127.0.0.1" | "localhost") && port.parse::<u16>().is_ok()
        })
    } else {
        host == format!("{}:{}", a.lan, a.tls_port)
    };
    if !host_ok || r.method() == "POST" && h.get("x-monitor").is_none_or(|s| s != "1") {
        return StatusCode::FORBIDDEN.into_response();
    }
    if r.method() == "POST"
        && h.get("sec-fetch-site")
            .is_some_and(|s| s != "same-origin" && s != "none")
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if matches!(r.uri().path(), "/api" | "/updates") && !valid(&a, peer, token(h, peer)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    r.extensions_mut().insert(peer);
    let mut res = next.run(r).await;
    let d = res.headers_mut();
    if peer.via_proxy {
        d.insert(
            "strict-transport-security",
            "max-age=86400".parse().unwrap(),
        );
    }
    d.insert("cache-control", "no-store".parse().unwrap());
    d.insert("x-frame-options", "DENY".parse().unwrap());
    d.insert("x-content-type-options", "nosniff".parse().unwrap());
    d.insert("referrer-policy", "no-referrer".parse().unwrap());
    d.insert("content-security-policy","default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'".parse().unwrap());
    res
}
// Expire every peer, including addresses that never log in again.
pub(crate) fn prune_attempts(f: &mut std::collections::HashMap<Peer, Vec<i64>>, ts: i64) {
    f.retain(|_, attempts| {
        attempts.retain(|n| ts - *n < 300);
        !attempts.is_empty()
    });
}

fn attempt(a: &State, peer: Peer) -> bool {
    let mut f = a.failed.lock().unwrap();
    let ts = now();
    prune_attempts(&mut f, ts);
    let attempts = f.entry(peer).or_default();
    if attempts.len() >= 6 {
        return false;
    }
    attempts.push(ts);
    true
}
fn check_password(hash: &str, password: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}
async fn login(
    Shared(a): Shared<State>,
    Extension(ip): Extension<Peer>,
    Json(v): Json<Value>,
) -> Response {
    let password = v["password"].as_str().unwrap_or("").to_owned();
    let username = v["username"].as_str().unwrap_or("").trim().to_owned();
    if password.len() > 256 || username.len() > 256 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(_permit) = a.login_gate.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    if !attempt(&a, ip) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let account = a.account.lock().unwrap().clone();
    let good = tokio::task::spawn_blocking(move || {
        check_password(&account.hash, &password) && username == account.username
    })
    .await
    .unwrap_or(false);
    if !good {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    a.failed.lock().unwrap().remove(&ip);
    let id: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(48)
        .map(char::from)
        .collect();
    {
        let mut s = a.sessions.lock().unwrap();
        s.retain(|_, v| v.1 > now());
        if s.len() > 64 {
            s.clear()
        }
        s.insert(id.clone(), (ip, now() + 28800));
    }
    let secure = ip.secure();
    let prefix = ip.cookie();
    (
        [(
            header::SET_COOKIE,
            format!("{prefix}{id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800{secure}"),
        )],
        Json(json!({"ok":true})),
    )
        .into_response()
}
async fn sse(Shared(a): Shared<State>, Extension(ip): Extension<Peer>, h: HeaderMap) -> Response {
    let key = token(&h, ip).to_owned();
    let events = BroadcastStream::new(a.changes.subscribe())
        .take_while(move |_| futures::future::ready(valid(&a, ip, &key)))
        .map(|_| Ok::<_, Infallible>(Event::default().data("refresh")));
    Sse::new(events)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(20)))
        .into_response()
}
async fn update_account(a: &State, peer: Peer, h: &HeaderMap, v: &Value) -> Result<()> {
    let _permit = a
        .login_gate
        .try_acquire()
        .map_err(|_| anyhow::anyhow!("Повторите через несколько секунд"))?;
    ensure!(valid(a, peer, token(h, peer)), "Войдите ещё раз");
    let username = v["username"].as_str().unwrap_or("").trim().to_owned();
    let old = v["current_password"].as_str().unwrap_or("").to_owned();
    let new = v["new_password"].as_str().unwrap_or("").to_owned();
    ensure!(
        (1..=64).contains(&username.chars().count())
            && username
                .chars()
                .all(|c| c.is_alphanumeric() || "._-@".contains(c)),
        "Логин должен содержать от 1 до 64 букв, цифр или символов . _ @ -"
    );
    ensure!(
        !old.is_empty() && old.len() <= 256,
        "Введите текущий пароль"
    );
    ensure!(
        new == v["confirm"].as_str().unwrap_or(""),
        "Новые пароли не совпадают"
    );
    ensure!(
        new.is_empty()
            || (new.chars().count() >= 16
                && new.len() <= 256
                && new.trim() == new
                && !new.chars().any(char::is_control)),
        "Новый пароль должен содержать от 16 символов, до 256 байт, без пробелов по краям"
    );
    let mut account = a.account.lock().unwrap().clone();
    ensure!(
        username != account.username || (!new.is_empty() && new != old),
        "Укажите новый логин или новый пароль"
    );
    ensure!(
        attempt(a, peer),
        "Слишком много попыток. Повторите через пять минут"
    );
    let updated = tokio::task::spawn_blocking(move || -> Result<Account> {
        ensure!(
            check_password(&account.hash, &old),
            "Текущий пароль неверен"
        );
        account.username = username;
        if !new.is_empty() {
            account.hash = Argon2::default()
                .hash_password(
                    new.as_bytes(),
                    &SaltString::generate(&mut rand::rngs::OsRng),
                )
                .map_err(|_| anyhow::anyhow!("Не удалось сохранить пароль"))?
                .to_string();
        }
        Ok(account)
    })
    .await??;
    ensure!(valid(a, peer, token(h, peer)), "Войдите ещё раз");
    updated.save(&a.dir.join("login.hash"))?;
    *a.account.lock().unwrap() = updated;
    a.sessions.lock().unwrap().clear();
    a.failed.lock().unwrap().clear();
    let _ = a.db.lock().unwrap().event(
        "Учётная запись",
        "Изменены данные входа. Все сеансы завершены",
    );
    a.notify();
    Ok(())
}
async fn api(
    Shared(a): Shared<State>,
    Extension(peer): Extension<Peer>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Response {
    if v["action"] == "account" {
        if let Err(e) = update_account(&a, peer, &h, &v).await {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":e.to_string()})),
            )
                .into_response();
        }
    }
    if v["action"] == "logout" || v["action"] == "account" {
        a.sessions.lock().unwrap().remove(token(&h, peer));
        return (
            [(
                header::SET_COOKIE,
                format!(
                    "{}; Max-Age=0; HttpOnly; SameSite=Strict; Path=/{}",
                    peer.cookie(),
                    peer.secure()
                ),
            )],
            Json(json!({"ok":true})),
        )
            .into_response();
    }
    match call(a, v).await {
        Ok(data) => data,
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":e.to_string()})),
        )
            .into_response(),
    }
}
#[derive(serde::Serialize)]
struct Snapshot {
    sites: Vec<crate::db::SiteSummary>,
    events: Vec<Value>,
    #[serde(flatten)]
    other: Value,
}
fn snapshot(a: &State) -> Result<Response> {
    let mut cfg = a.settings();
    let username = a.account.lock().unwrap().username.clone();
    let has = !cfg.mail.password.is_empty();
    cfg.mail.password.clear();
    let (sites, events, groups) = {
        let db = a.db.lock().unwrap();
        (db.summary()?, db.events()?, db.groups()?)
    };
    let q = a.queue.lock().unwrap();
    let other = json!({"ts":now(),"username":username,"settings":cfg,"has_password":has,"internet":a.net.lock().unwrap().clone(),"resources":a.resources.lock().unwrap().clone(),"groups":groups,"running":q.running,"queued":q.requested,"due":q.due,"defaults":Target::default(),"preview":a.test_mode,"upgrades":a.upgrades.view(a)});
    drop(q);
    Ok(Json(Snapshot {
        sites,
        events,
        other,
    })
    .into_response())
}
fn save_settings(a: &State, v: &Value) -> Result<()> {
    let action = v["action"].as_str().unwrap_or_default();
    let mut cfg = a.cfg.lock().unwrap();
    if let Some(expected) = v.get("previous_days") {
        ensure!(
            expected.as_i64() == Some(cfg.days),
            "Срок хранения уже изменён. Обновите страницу."
        );
    }
    if action == "cancel_retention" || v.get("previous_apply_at").is_some() {
        ensure!(
            v["previous_apply_at"].as_i64() == Some(cfg.retention_grace.map_or(0, |g| g.apply_at)),
            "Срок хранения уже изменён. Обновите страницу."
        );
    }
    if action == "cancel_retention" {
        ensure!(
            cfg.retention_grace.is_some() && v["previous_days"] == cfg.days,
            "Нет такого запланированного сокращения"
        );
        let mut restored = cfg.clone();
        restored.days = cfg.active_days();
        restored.retention_grace = None;
        a.persist_settings(&restored)?;
        *cfg = restored;
        return Ok(());
    }
    let old = cfg.clone();
    let mut c: Settings = if action == "mail" {
        let mut next = old.clone();
        next.mail = serde_json::from_value(v["mail"].clone())
            .map_err(|_| anyhow::anyhow!("Проверьте параметры почты"))?;
        next
    } else {
        let mut next: Settings = serde_json::from_value(v["settings"].clone())
            .map_err(|_| anyhow::anyhow!("Проверьте числовые поля и IP DNS-сервера"))?;
        if v["settings"].get("days").is_none() {
            next.days = old.days;
        }
        if action == "schedule" {
            next.mail = old.mail.clone();
        }
        next
    };
    c.local_dns = old.local_dns;
    if c.mail.password.is_empty()
        && v["forget"] != true
        && c.mail.host == old.mail.host
        && c.mail.login == old.mail.login
        && c.mail.from == old.mail.from
    {
        c.mail.password = old.mail.password
    }
    if v["forget"] == true && action != "schedule" {
        c.mail.password.clear();
    }
    c.retention_grace = cfg.grace_for(c.days, now());
    c.valid()?;
    a.persist_settings(&c)?;
    *cfg = c;
    drop(cfg);
    if action != "mail" {
        a.queue.lock().unwrap().due.clear();
    }
    Ok(())
}

async fn call(a: State, v: Value) -> Result<Response> {
    let action = v["action"].as_str().unwrap_or("");
    let name = v["name"].as_str().unwrap_or("");
    match action {
        "status" => return snapshot(&a),
        "upgrade_config" | "upgrade_check" | "upgrade_install" | "upgrade_rollback" => {
            return Ok(Json(crate::upgrade::handle(&a, &v).await?).into_response());
        }
        "events" => {
            let rows =
                a.db.lock()
                    .unwrap()
                    .events_page(v["before"].as_i64().unwrap_or(i64::MAX))?;
            return Ok(Json(rows).into_response());
        }
        "create_group" => {
            a.db.lock().unwrap().create_group(name)?;
        }
        "line" | "history" | "metrics" | "charts" | "availability" => {
            let period = v["period"].as_i64().unwrap_or(86400);
            let name = name.to_owned();
            let line = action == "line";
            let metrics = action == "metrics";
            let availability = action == "availability";
            let charts = action == "charts";
            let dir = a.dir.clone();
            let permit = a.reader.clone().acquire_owned().await?;
            return tokio::task::spawn_blocking(move || {
                let _guard = permit;
                let reader = crate::db::Db::reader(&dir.join("monitor.db"))?;
                if availability {
                    Ok(Json(reader.availability(period)?).into_response())
                } else if charts {
                    Ok(Json(reader.charts(&name, period)?).into_response())
                } else if metrics {
                    Ok(Json(reader.usage(period)?).into_response())
                } else if line {
                    Ok(Json(reader.line(period)?).into_response())
                } else {
                    Ok(Json(reader.history(&name, period)?).into_response())
                }
            })
            .await?;
        }
        "add" => {
            let mut list = vec![];
            for n in v["text"]
                .as_str()
                .unwrap_or("")
                .split(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';')
                .filter(|x| !x.is_empty())
            {
                let mut t = Target::from_name(n)?;
                t.group = v["group"].as_str().unwrap_or("").trim().to_owned();
                list.push(t);
            }
            a.db.lock().unwrap().add(list)?;
        }
        "notify_down" => {
            let enabled = v["enabled"]
                .as_bool()
                .ok_or_else(|| anyhow::anyhow!("Укажите состояние уведомлений"))?;
            a.db.lock().unwrap().set_outage_mail(name, enabled)?;
        }
        "update" => {
            let t: Target = serde_json::from_value(v["target"].clone())?;
            let key = t.name.clone();
            let notify_down = v
                .get("notify_down")
                .map(|value| {
                    value
                        .as_bool()
                        .ok_or_else(|| anyhow::anyhow!("Укажите состояние уведомлений"))
                })
                .transpose()?;
            let changed = a.db.lock().unwrap().update(t, notify_down)?;
            if changed {
                a.queue.lock().unwrap().due.remove(&key);
            }
        }
        "delete" => {
            a.db.lock().unwrap().delete(name)?;
            let mut q = a.queue.lock().unwrap();
            q.due.remove(name);
            q.requested.remove(name);
            q.manual.remove(name);
        }
        "check" => {
            let targets = a.db.lock().unwrap().targets()?;
            let mut q = a.queue.lock().unwrap();
            let mut added = 0;
            for t in targets {
                if (if name.is_empty() {
                    t.enabled
                } else {
                    t.name == name
                }) && !q.running.contains(&t.name)
                    && now() - q.manual.get(&t.name).copied().unwrap_or(0) >= 15
                {
                    q.manual.insert(t.name.clone(), now());
                    q.requested.insert(t.name);
                    added += 1
                }
            }
            ensure!(
                added > 0,
                "Дождитесь завершения проверки или повторите через 15 секунд"
            );
        }
        "settings" | "mail" | "schedule" | "cancel_retention" => {
            let app = a.clone();
            tokio::task::spawn_blocking(move || save_settings(&app, &v)).await??;
        }
        "mailtest" => {
            ensure!(
                !a.test_mode,
                "Демонстрационный режим. Письма не отправляются"
            );
            let _guard = a
                .testing
                .try_acquire()
                .map_err(|_| anyhow::anyhow!("Тест уже идёт"))?;
            let c = a.settings();
            ensure!(
                !c.mail.password.is_empty(),
                "Сначала сохраните пароль почты"
            );
            let ok=deliver(&c.mail,"Проверка почты · Keenetic Domain Monitor\nСервер принял тестовое сообщение от монитора.").await.is_ok();
            a.db.lock().unwrap().event(
                "Почта",
                if ok {
                    "Тестовое письмо передано SMTP-серверу"
                } else {
                    "Не удалось отправить тестовое письмо"
                },
            )?;
            ensure!(
                ok,
                "Ошибка отправки. Проверьте сервер, TLS, адреса и пароль приложения"
            );
        }
        _ => anyhow::bail!("Неизвестная операция"),
    }
    a.notify();
    Ok(Json(json!({"ok":true})).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_peers_are_removed_without_erasing_recent_failures() {
        let mut f = std::collections::HashMap::new();
        let peer = |i| Peer {
            ip: std::net::Ipv4Addr::new(192, 168, 1, i).into(),
            via_proxy: false,
        };
        for i in 1..=250 {
            f.insert(peer(i), vec![500, 700]);
        }
        f.insert(peer(251), vec![700, 701, 995]);
        prune_attempts(&mut f, 1000);
        assert_eq!(f.len(), 1);
        assert_eq!(f[&peer(251)], [701, 995]);
        prune_attempts(&mut f, 1295);
        assert!(f.is_empty());
    }
}

#[cfg(test)]
#[path = "../tests/rust/web.rs"]
mod regression;
