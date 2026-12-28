use crate::{dns, model::*};
use anyhow::{Result, ensure};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, process::Command, time::timeout};
use x509_parser::prelude::*;
fn elapsed(t: Instant) -> u64 {
    t.elapsed().as_millis().max(1) as u64
}
fn tls_config() -> Arc<ClientConfig> {
    static CONF: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONF.get_or_init(|| {
        let mut config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
            .with_no_client_auth();
        config.resumption = rustls::client::Resumption::in_memory_sessions(8);
        Arc::new(config)
    })
    .clone()
}
async fn measure<F: std::future::Future<Output = Result<Test>>>(limit: Duration, f: F) -> Test {
    let st = Instant::now();
    match timeout(limit, f).await {
        Ok(Ok(mut r)) => {
            r.ms = elapsed(st);
            r
        }
        Ok(Err(e)) => Test::new(
            "fail",
            elapsed(st),
            format!("{e:#}").chars().take(190).collect::<String>(),
        ),
        Err(_) => Test::new("fail", elapsed(st), "Тайм-аут"),
    }
}
async fn tls(name: &str, addr: SocketAddr) -> Result<Test> {
    tls_with(name, addr, tls_config()).await
}
async fn tls_with(name: &str, addr: SocketAddr, config: Arc<ClientConfig>) -> Result<Test> {
    let s = TcpStream::connect(addr).await?;
    let stream = tokio_rustls::TlsConnector::from(config)
        .connect(ServerName::try_from(name.to_owned())?, s)
        .await?;
    let cert = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| anyhow::anyhow!("Нет сертификата"))?;
    let (_, leaf) = X509Certificate::from_der(cert.as_ref())
        .map_err(|_| anyhow::anyhow!("Ошибка разбора сертификата"))?;
    let days = (leaf.validity().not_after.timestamp() - now()) / 86400;
    let mut test = Test::new(
        "ok",
        0,
        format!("Сертификат действителен ещё {days} дн. · {}", leaf.issuer()),
    );
    test.days = Some(days);
    Ok(test)
}
fn response(code: http::StatusCode, loc: Option<&http::HeaderValue>) -> Test {
    let extra = loc
        .and_then(|x| x.to_str().ok())
        .unwrap_or("")
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .chars()
        .take(140)
        .collect::<String>();
    let status = if code.is_success() || code.is_redirection() {
        "ok"
    } else if code.is_client_error() {
        "warn"
    } else {
        "fail"
    };
    Test::new(status, 0, format!("{code} {extra}"))
}
async fn web(t: &Target, addr: SocketAddr, secure: bool, lim: Duration) -> Result<Test> {
    let scheme = if secure { "https" } else { "http" };
    let u = format!("{scheme}://{}:{}{}", t.name, addr.port(), t.path);
    let cli = reqwest::Client::builder()
        .no_proxy()
        // Each probe uses its own resolved address and only reads the headers.
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&t.name, addr)
        .use_preconfigured_tls((*tls_config()).clone())
        .timeout(lim)
        .build()?;
    let r = cli
        .get(&u)
        .header("User-Agent", "Keenetic-Domain-Monitor/0.1")
        .send()
        .await?;
    Ok(response(r.status(), r.headers().get("location")))
}
async fn h3check(t: &Target, addr: SocketAddr) -> Result<Test> {
    h3_with(t, addr, (*tls_config()).clone()).await
}
async fn h3_with(t: &Target, addr: SocketAddr, mut tls: ClientConfig) -> Result<Test> {
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut ep = quinn::Endpoint::client(
        if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()?,
    )?;
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let q = ep.connect(addr, &t.name)?.await?;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(q.clone())).await?;
    let get = async {
        let req = http::Request::builder()
            .uri(format!("https://{}:{}{}", t.name, addr.port(), t.path))
            .method("GET")
            .body(())?;
        let mut stream = sender.send_request(req).await?;
        stream.finish().await?;
        let r = stream.recv_response().await?;
        Ok::<_, anyhow::Error>(response(r.status(), r.headers().get("location")))
    };
    let res =
        tokio::select! {r=get=>r,_=driver.wait_idle()=>Err(anyhow::anyhow!("Сеанс HTTP/3 закрыт"))};
    q.close(0u32.into(), b"done");
    res
}
async fn ping(ip: IpAddr) -> Result<Test> {
    let paths = if ip.is_ipv4() {
        ["/bin/ping", "/sbin/ping", "/opt/bin/ping"]
    } else {
        ["/bin/ping6", "/sbin/ping6", "/opt/bin/ping6"]
    };
    let Some(p) = paths.iter().find(|p| std::path::Path::new(p).exists()) else {
        return Ok(Test::new("skip", 0, "Нет утилиты ping"));
    };
    let r = Command::new(p)
        .args(["-n", "-c", "1", &ip.to_string()])
        .kill_on_drop(true)
        .output()
        .await?;
    if r.status.success() {
        Ok(Test::new("ok", 0, "ICMP echo"))
    } else {
        Ok(Test::new("unknown", 0, "Нет ответа ICMP или прав на ping"))
    }
}
fn routable_v6(ip: IpAddr) -> bool {
    // UDP connect selects a kernel route locally without transmitting a packet.
    std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect(SocketAddr::new(ip, 443)))
        .is_ok()
}
async fn family(t: &Target, c: &Settings, ip: IpAddr, s: &mut Sample) {
    let suffix = if ip.is_ipv4() { "4" } else { "6" };
    let lim = Duration::from_secs(c.timeout);
    if ip.is_ipv6() && !routable_v6(ip) {
        s.tests.insert(
            "ipv6".into(),
            Test::new("skip", 0, "Нет маршрута IPv6 у роутера"),
        );
        return;
    }
    let tcp = async {
        if t.tcp == 0 {
            return None;
        }
        Some(
            measure(lim, async {
                TcpStream::connect((ip, t.tcp)).await?;
                Ok(Test::new("ok", 0, format!("{ip} · TCP {}", t.tcp)))
            })
            .await,
        )
    };
    let http = async {
        if t.http == 0 {
            return None;
        }
        Some(measure(lim, web(t, (ip, t.http).into(), false, lim)).await)
    };
    let cert = async {
        if t.https == 0 {
            return None;
        }
        Some(measure(lim, tls(&t.name, (ip, t.https).into())).await)
    };
    let (a, b, d) = tokio::join!(tcp, http, cert);
    let https = async {
        if t.https == 0 {
            return None;
        }
        Some(measure(lim, web(t, (ip, t.https).into(), true, lim)).await)
    };
    let udp = async {
        if t.quic == 0 {
            return None;
        }
        let mut z = measure(lim, h3check(t, (ip, t.quic).into())).await;
        if z.status == "fail" && (z.detail == "Тайм-аут" || z.detail.contains("timed out")) {
            z.status = "unknown".into();
            z.detail = "Нет ответа QUIC. Поддержка HTTP/3 не подтверждена".into()
        }
        Some(z)
    };
    let icmp = async {
        if !t.ping {
            return None;
        }
        let mut x = measure(lim, ping(ip)).await;
        if !x.ok() && x.status != "skip" {
            x.status = "unknown".into()
        }
        Some(x)
    };
    let (e, f, g) = tokio::join!(https, udp, icmp);
    for (k, v) in [
        ("tcp", a),
        ("http", b),
        ("tls", d),
        ("https", e),
        ("quic", f),
        ("ping", g),
    ] {
        if let Some(r) = v {
            s.tests.insert(format!("{k}{suffix}"), r);
        }
    }
}
pub fn diagnose(t: &Target, s: &Sample, online: bool) -> (&'static str, String) {
    let local: Vec<_> = s
        .dns
        .iter()
        .filter(|r| r.server.starts_with("Keenetic"))
        .collect();
    if s.ips.is_empty() {
        let txt = if !online {
            "Обе контрольные точки недоступны. Проверьте интернет"
        } else if local.iter().any(|x| !x.ips.is_empty()) {
            "Нет публичного адреса. Локальные адреса исключены"
        } else if s.dns.iter().any(|x| x.status == "ok") {
            "Внешний DNS ответил. Проверьте DNS роутера"
        } else if local.iter().any(|x| x.detail.contains("NXDomain")) {
            "DNS сообщает, что домен не существует"
        } else {
            "DNS не вернул A или AAAA"
        };
        return ("down", txt.into());
    }
    let checks: Vec<_> = s
        .tests
        .iter()
        .filter(|(k, _)| {
            !k.starts_with("ping")
                && !k.starts_with("ipv")
                && (!k.starts_with("quic") || t.require_quic)
        })
        .collect();
    let success = checks.iter().any(|(_, v)| v.ok() || v.status == "warn");
    if checks.is_empty() && (t.tcp > 0 || t.http > 0 || t.https > 0 || t.require_quic) {
        return ("partial", "Нет доступного маршрута для проверок".into());
    }
    // An HTTP redirect can still work while the HTTPS service itself is offline.
    let unavailable = |prefix: &str| {
        let mut selected = checks
            .iter()
            .filter(|(k, _)| k.trim_end_matches(['4', '6']) == prefix);
        selected.clone().next().is_some() && selected.all(|(_, r)| r.status == "fail")
    };
    let web_down =
        unavailable("https") || unavailable("tls") || t.https == 0 && unavailable("http");
    if !online && (!success || web_down) {
        return (
            "down",
            "Обе контрольные точки и основной сервис не ответили. Вероятен общий сбой интернета"
                .to_string(),
        );
    }
    for (name, label) in [
        ("tcp", "TCP-соединение"),
        ("tls", "TLS или сертификат"),
        ("https", "Ответ HTTPS"),
        ("http", "Ответ HTTP"),
        ("quic", "HTTP/3 по UDP"),
    ] {
        if let Some((key, r)) = checks
            .iter()
            .find(|(k, r)| k.trim_end_matches(['4', '6']) == name && !r.ok())
        {
            if web_down && !unavailable(name) {
                continue;
            }
            let hard = web_down || !success && r.status == "fail";
            return (
                if hard { "down" } else { "partial" },
                format!(
                    "{} · IPv{} · {}",
                    label,
                    key.chars().last().unwrap_or('4'),
                    r.detail
                ),
            );
        }
    }
    if local
        .iter()
        .any(|r| r.status == "error" || r.status == "truncated")
    {
        return (
            "partial",
            "Часть DNS-запросов к Keenetic не выполнена".into(),
        );
    }
    ("up", "Обязательные проверки пройдены".into())
}
pub async fn run(t: &Target, c: &Settings, online: bool) -> Sample {
    run_with(t, c, online, dns::resolve).await
}
async fn run_with(
    t: &Target,
    c: &Settings,
    online: bool,
    resolve: impl AsyncFn(&Target, &Settings) -> Vec<Answer>,
) -> Sample {
    let start = Instant::now();
    let mut attempt = 0;
    loop {
        let mut s = Sample {
            ts: now(),
            tries: attempt + 1,
            dns: resolve(t, c).await,
            ..Default::default()
        };
        for d in s.dns.iter().filter(|a| a.server.starts_with("Keenetic")) {
            for &ip in &d.ips {
                if public(ip) && !s.ips.contains(&ip) {
                    s.ips.push(ip)
                }
            }
        }
        for v4 in [true, false] {
            let addrs: Vec<_> = s
                .ips
                .iter()
                .copied()
                .filter(|a| a.is_ipv4() == v4)
                .collect();
            if !addrs.is_empty() {
                let ip = addrs[attempt as usize % addrs.len()];
                s.tests.insert(
                    if v4 { "ipv4" } else { "ipv6" }.into(),
                    Test::new("ok", 0, ip.to_string()),
                );
                family(t, c, ip, &mut s).await;
            }
        }
        s.ips.sort();
        let (state, why) = diagnose(t, &s, online);
        s.state = state.into();
        s.cause = why;
        s.ts = now();
        s.elapsed = elapsed(start);
        if s.state == "up" || attempt == c.retries || !online {
            return s;
        }
        drop(s);
        attempt += 1;
        tokio::time::sleep(Duration::from_secs(c.pause)).await;
    }
}
pub async fn internet() -> [Test; 2] {
    check_points(([1, 1, 1, 1], 443).into(), ([8, 8, 8, 8], 443).into()).await
}
async fn check_points(a: SocketAddr, b: SocketAddr) -> [Test; 2] {
    async fn point(addr: SocketAddr) -> Test {
        measure(Duration::from_secs(4), async {
            let s = TcpStream::connect(addr).await?;
            ensure!(s.peer_addr()? == addr);
            Ok(Test::new("ok", 0, addr.ip().to_string()))
        })
        .await
    }
    let (a, b) = tokio::join!(point(a), point(b));
    [a, b]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn repeated_http_probes_close_their_connections() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Exercise the real transport without contacting any external host.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            for _ in 0..200 {
                let (mut socket, _) = listener.accept().await?;
                let mut buf = [0; 512];
                let mut used = 0;
                loop {
                    let n = socket.read(&mut buf[used..]).await?;
                    ensure!(n > 0, "truncated request");
                    used += n;
                    if buf[..used].windows(4).any(|s| s == b"\r\n\r\n") {
                        break;
                    }
                }
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                // No idle pool or leaked response may keep this socket open.
                ensure!(
                    timeout(Duration::from_secs(3), socket.read(&mut buf)).await?? == 0,
                    "connection was retained"
                );
            }
            Ok::<_, anyhow::Error>(())
        });
        let t = Target::from_name("probe.example.org")?;
        for _ in 0..200 {
            let result = web(&t, addr, false, Duration::from_secs(5)).await?;
            assert!(result.ok());
        }
        server.await??;
        Ok(())
    }

    #[test]
    fn udp_silence_not_outage() {
        let t = Target::default();
        let mut s = Sample::default();
        s.ips.push("1.1.1.1".parse().unwrap());
        s.tests.insert("https4".into(), Test::new("ok", 1, "200"));
        s.tests
            .insert("quic4".into(), Test::new("unknown", 0, "timeout"));
        assert_eq!(diagnose(&t, &s, true).0, "up");
        s.tests.insert("https4".into(), Test::new("fail", 1, "503"));
        assert_eq!(diagnose(&t, &s, true).0, "down");
    }
    #[test]
    fn redirect_does_not_hide_https_outage() {
        let t = Target::default();
        let mut s = Sample::default();
        s.ips.push("1.1.1.1".parse().unwrap());
        s.tests.insert("http4".into(), Test::new("ok", 1, "301"));
        for key in ["tcp4", "tls4", "https4"] {
            s.tests.insert(key.into(), Test::new("fail", 5, "timeout"));
        }
        assert_eq!(diagnose(&t, &s, true).0, "down");
        assert!(diagnose(&t, &s, false).1.contains("интернета"));
        for key in ["tcp6", "tls6", "https6"] {
            s.tests.insert(key.into(), Test::new("ok", 15, "ok"));
        }
        assert_eq!(diagnose(&t, &s, true).0, "partial");
        assert_eq!(s.timing("https"), Some(15));
    }
    #[test]
    fn distinguishes_local_dns_failure_from_connectivity_loss() {
        let t = Target::default();
        let mut sample = Sample::default();
        sample.dns.push(Answer {
            server: "Keenetic".into(),
            status: "error".into(),
            detail: "NXDomain".into(),
            ..Default::default()
        });
        assert!(diagnose(&t, &sample, true).1.contains("не существует"));
        sample.dns.push(Answer {
            server: "External".into(),
            status: "ok".into(),
            ips: vec!["192.0.2.1".parse().unwrap()],
            ..Default::default()
        });
        let (state, cause) = diagnose(&t, &sample, true);
        assert_eq!(state, "down");
        assert!(cause.contains("DNS роутера"));
        assert!(diagnose(&t, &sample, false).1.contains("интернет"));
        sample.dns[0].ips.push("192.168.1.1".parse().unwrap());
        assert!(
            diagnose(&t, &sample, true)
                .1
                .contains("Локальные адреса исключены")
        );
    }

    #[test]
    fn partial_dns_reply_and_mandatory_http3_are_visible() {
        let mut t = Target::default();
        let mut s = Sample::default();
        s.ips.push("1.1.1.1".parse().unwrap());
        s.tests.insert("https4".into(), Test::new("ok", 1, "200"));
        s.dns.push(Answer {
            server: "Keenetic".into(),
            status: "truncated".into(),
            ..Default::default()
        });
        assert_eq!(diagnose(&t, &s, true).0, "partial");
        s.dns[0].status = "ok".into();
        s.tests
            .insert("quic4".into(), Test::new("unknown", 1, "timeout"));
        assert_eq!(diagnose(&t, &s, true).0, "up");
        t.require_quic = true;
        let (state, why) = diagnose(&t, &s, true);
        assert_eq!(state, "partial");
        assert!(why.contains("HTTP/3"));
    }

    #[test]
    fn dns_down() {
        assert_eq!(
            diagnose(&Target::default(), &Sample::default(), true).0,
            "down"
        );
    }
}

#[cfg(test)]
#[path = "../tests/rust/probe.rs"]
mod regression;
