mod db;
mod dns;
mod engine;
mod github;
mod model;
mod probe;
mod release;
mod upgrade;
mod web;
use anyhow::{Context, Result, ensure};
use argon2::{Argon2, PasswordHasher, password_hash::SaltString};
use engine::{App, State};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use model::*;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
fn tls(dir: &std::path::Path, lan: IpAddr) -> Result<TlsAcceptor> {
    let k = dir.join("panel.key");
    let c = dir.join("panel.der");
    if !c.exists() || !k.exists() {
        let rcgen::CertifiedKey { cert, key_pair } = rcgen::generate_simple_self_signed(vec![
            lan.to_string(),
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])?;
        save_private(&k, &key_pair.serialize_der())?;
        save_private(&c, cert.der().as_ref())?;
        save_private(&dir.join("panel.crt"), cert.pem().as_bytes())?;
    }
    let mut conf = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(std::fs::read(c)?)],
            PrivatePkcs8KeyDer::from(std::fs::read(k)?).into(),
        )?;
    // Bound resumable sessions separately for LAN and the KeenDNS listener.
    conf.session_storage = rustls::server::ServerSessionMemoryCache::new(8);
    Ok(TlsAcceptor::from(Arc::new(conf)))
}
async fn serve(
    listener: TcpListener,
    router: axum::Router,
    secure: Option<TlsAcceptor>,
) -> Result<()> {
    let limit = Arc::new(Semaphore::new(36));
    loop {
        let (stream, peer) = listener.accept().await?;
        let ip = peer.ip();
        if let Some(addr) = listener.local_addr().ok().map(|x| x.ip()) {
            if !permitted(addr, ip) {
                continue;
            }
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let service = TowerToHyperService::new(router.clone().layer(axum::Extension(ip)));
        let tls = secure.clone();
        tokio::spawn(async move {
            let _guard = permit;
            let io: Box<dyn Duplex> = if let Some(t) = tls {
                match tokio::time::timeout(Duration::from_secs(7), t.accept(stream)).await {
                    Ok(Ok(s)) => Box::new(s),
                    _ => return,
                }
            } else {
                Box::new(stream)
            };
            let mut builder = Builder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10));
            let _ = tokio::time::timeout(
                Duration::from_secs(600),
                builder.serve_connection(TokioIo::new(io), service),
            )
            .await;
        });
    }
}
fn permitted(addr: IpAddr, ip: IpAddr) -> bool {
    match (addr, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if a.is_loopback() => b.is_loopback(),
        (IpAddr::V4(a), IpAddr::V4(b)) => a.is_private() && a.octets()[..3] == b.octets()[..3],
        _ => false,
    }
}
trait Duplex: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Duplex for T {}
fn env(k: &str, v: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| v.to_owned())
}

fn main() -> Result<()> {
    // Drop supplementary groups and root before Tokio can start any threads.
    unsafe {
        libc::umask(0o077);
    }
    #[cfg(target_os = "linux")]
    if unsafe { libc::geteuid() } == 0 {
        let uid = 38687;
        unsafe {
            ensure!(
                libc::setgroups(0, std::ptr::null()) == 0
                    && libc::setgid(uid) == 0
                    && libc::setuid(uid) == 0
                    && libc::geteuid() == uid
                    && libc::getegid() == uid,
                "Не удалось понизить привилегии"
            );
        }
    }
    start()
}
#[tokio::main(worker_threads = 2)]
async fn start() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let dir = PathBuf::from(env("DM_DATA", "state"));
    let cmd = args.first().map(String::as_str).unwrap_or("serve");
    let config = dir.join("config.toml");
    let lan = env("DM_LAN", "192.168.1.1").parse::<Ipv4Addr>()?;
    let port: u16 = env("DM_PORT", "8787").parse()?;
    if cmd == "--version" {
        println!("Domain Monitor {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let mut cfg: Settings = if config.exists() {
        toml::from_str(&std::fs::read_to_string(&config)?)
            .map_err(|_| anyhow::anyhow!("Невозможно прочитать config.toml"))?
    } else {
        Default::default()
    };
    if cmd == "probe" {
        let t = Target::from_name(args.get(1).context("Укажите домен")?)?;
        cfg.retries = 0;
        println!(
            "{}",
            serde_json::to_string(&probe::run(&t, &cfg, true).await)?
        );
        return Ok(());
    }
    let fresh = cmd == "init-new";
    if cmd == "init" || fresh {
        std::fs::create_dir_all(&dir)?;
        ensure!(
            !dir.join("login.hash").exists(),
            "Учётная запись уже создана"
        );
        let mut line = String::new();
        if fresh {
            use rand::{Rng, distributions::Alphanumeric};
            ensure!(
                lan.is_private() && std::fs::read_dir(&dir)?.next().is_none(),
                "Требуется пустой каталог и локальный адрес роутера"
            );
            let _local = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                .context("Локальный порт занят")?;
            let _https = std::net::TcpListener::bind((lan, port))
                .context("Проверьте DM_LAN и доступность порта")?;
            line = rand::rngs::OsRng
                .sample_iter(&Alphanumeric)
                .take(28)
                .map(char::from)
                .collect();
        } else {
            std::io::stdin().read_line(&mut line)?;
        }
        let pw = line.trim();
        ensure!(
            pw.len() >= 16 && pw.len() <= 200,
            "Пароль от 16 до 200 символов"
        );
        let hash = Argon2::default()
            .hash_password(pw.as_bytes(), &SaltString::generate(&mut rand::rngs::OsRng))
            .map_err(|_| anyhow::anyhow!("Ошибка хеширования"))?
            .to_string();
        cfg.local_dns = env("DM_DNS", &lan.to_string()).parse()?;
        cfg.provider = std::env::var("DM_PROVIDER")
            .ok()
            .and_then(|s| s.parse().ok());
        cfg.mail.host = env("DM_SMTP", "");
        cfg.mail.port = env("DM_SMTP_PORT", "465").parse()?;
        cfg.mail.from = env("DM_FROM", "");
        cfg.mail.to = env("DM_TO", "");
        cfg.mail.login = env("DM_LOGIN", "");
        cfg.valid()?;
        let mut db = db::Db::open(&dir.join("monitor.db"))?;
        let ts = args[1..]
            .iter()
            .map(|n| Target::from_name(n))
            .collect::<Result<Vec<_>>>()?;
        if !ts.is_empty() && db.targets()?.is_empty() {
            db.add(ts)?;
        }
        save_private(&config, toml::to_string_pretty(&cfg)?.as_bytes())?;
        tls(&dir, lan.into())?;
        save_private(&dir.join("login.hash"), hash.as_bytes())?;
        if fresh {
            upgrade::new_install(&dir)?;
            println!("{pw}");
        } else {
            println!("Инициализировано доменов: {}", db.targets()?.len());
        }
        return Ok(());
    }
    ensure!(cmd == "serve", "Ожидается init, serve или probe");
    let account = Account::load(&dir.join("login.hash")).context("Проверьте данные входа")?;
    cfg.valid()?;
    let (email, rx) = tokio::sync::mpsc::channel(128);
    let preview = env("DM_PREVIEW", "0") == "1";
    let db = db::Db::open(&dir.join("monitor.db"))?;
    // Upgrade old installations only once. Later choices in the UI survive restarts.
    if db.flag("retention_365") != "1" {
        if cfg.days == 30 {
            cfg.days = 365;
            save_private(&config, toml::to_string_pretty(&cfg)?.as_bytes())?;
        }
        db.mark("retention_365", "1")?;
    }
    let a: State = Arc::new(App {
        dir: dir.clone(),
        db: Mutex::new(db),
        cfg: Mutex::new(cfg),
        queue: Default::default(),
        account: Mutex::new(account),
        reader: Arc::new(Semaphore::new(1)),
        sessions: Default::default(),
        failed: Default::default(),
        login_gate: Semaphore::new(1),
        upgrades: upgrade::Manager::open(&dir)?,
        testing: Semaphore::new(1),
        changes: tokio::sync::broadcast::channel(16).0,
        email,
        net: Mutex::new(serde_json::json!({"status":"waiting"})),
        resources: Default::default(),
        lan: lan.into(),
        tls_port: port,
        test_mode: preview,
    });
    let local = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let router = web::routes(a.clone());
    let secured = if env("DM_TUNNEL_ONLY", "0") == "1" || preview {
        None
    } else {
        // Entware may mount the USB drive before the LAN interface is assigned.
        let addr = SocketAddr::new(lan.into(), port);
        let listener = loop {
            match TcpListener::bind(addr).await {
                Ok(v) => break v,
                Err(err) if err.kind() == std::io::ErrorKind::AddrNotAvailable => {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                Err(err) => return Err(err.into()),
            }
        };
        Some((listener, tls(&dir, lan.into())?))
    };
    // The router terminates public HTTPS. Its private upstream has its own
    // loopback-only TLS listener, separate from local SSH and LAN sessions.
    let alias = env("DM_KEENDNS_HOST", "");
    if !alias.is_empty() && env("DM_TUNNEL_ONLY", "0") != "1" {
        let name = domain(&alias)?;
        let upstream: u16 = env("DM_KEENDNS_PORT", "8788").parse()?;
        ensure!(
            upstream >= 1024 && upstream != port,
            "Некорректный порт KeenDNS"
        );
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, upstream)).await?;
        let restricted = router.clone().layer(axum::Extension(web::KeenDns {
            name: name.into(),
            port: upstream,
        }));
        let accept = tls(&dir, lan.into())?;
        tokio::spawn(async move {
            if let Err(e) = serve(socket, restricted, Some(accept)).await {
                eprintln!("KeenDNS listener: {e}");
            }
        });
    }
    tokio::spawn(engine::metrics(a.clone()));
    if !preview {
        tokio::spawn(upgrade::worker(a.clone()));
        tokio::spawn(engine::mailer(a.clone(), rx));
        tokio::spawn(engine::internet(a.clone()));
        tokio::spawn(engine::scheduler(a.clone()));
    }
    eprintln!(
        "Domain Monitor активен. Порт {port}, HTTPS в локальной сети: {}",
        secured.is_some()
    );
    if let Some((listener, secure)) = secured {
        tokio::try_join!(
            serve(local, router.clone(), None),
            serve(listener, router, Some(secure))
        )?;
    } else {
        serve(local, router, None).await?;
    }
    Ok(())
}
#[cfg(test)]
#[path = "../tests/rust/support.rs"]
mod support;

#[test]
fn local_boundary() {
    let lan = "192.168.1.1".parse().unwrap();
    assert!(permitted(lan, "192.168.1.100".parse().unwrap()));
    for s in ["172.16.5.2", "10.0.0.1", "192.168.2.2", "1.1.1.1"] {
        assert!(!permitted(lan, s.parse().unwrap()))
    }
    assert!(!permitted("127.0.0.1".parse().unwrap(), lan))
}
