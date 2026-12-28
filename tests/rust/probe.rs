use super::*;
use http::StatusCode;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

#[test]
fn http_codes_and_redirect_privacy() {
    for (code, kind) in [
        (200, "ok"),
        (301, "ok"),
        (401, "warn"),
        (429, "warn"),
        (503, "fail"),
    ] {
        let header = "/new?token=hidden#part".parse().unwrap();
        let r = response(StatusCode::from_u16(code).unwrap(), Some(&header));
        assert_eq!(r.status, kind);
        assert!(r.detail.ends_with("/new"));
    }
}

#[test]
fn diagnoses_consider_all_families_and_primary_service() {
    let mut t = Target::default();
    let mut s = Sample {
        ips: vec![[1, 1, 1, 1].into()],
        ..Default::default()
    };
    assert_eq!(diagnose(&t, &s, true).0, "partial");
    for (k, v) in [("tcp4", "fail"), ("tcp6", "ok"), ("https4", "fail")] {
        s.tests.insert(k.into(), Test::new(v, 1, k));
    }
    let (state, cause) = diagnose(&t, &s, true);
    assert_eq!(state, "down");
    assert!(cause.contains("HTTPS"));
    t.https = 0;
    s.tests.clear();
    s.tests.insert("http6".into(), Test::new("fail", 2, "503"));
    assert_eq!(diagnose(&t, &s, true).0, "down");
    s.tests.insert("http6".into(), Test::new("warn", 2, "403"));
    assert_eq!(diagnose(&t, &s, true).0, "partial");
    s.tests.clear();
    s.tests
        .insert("tls4".into(), Test::new("fail", 1, "certificate"));
    assert!(diagnose(&t, &s, true).1.contains("TLS"));
}

#[tokio::test]
async fn points_use_independent_connections() -> Result<()> {
    let server = TcpListener::bind("127.0.0.1:0").await?;
    let addr = server.local_addr()?;
    let closed = tokio::net::TcpSocket::new_v4()?;
    closed.bind("127.0.0.1:0".parse()?)?;
    let [a, b] = check_points(addr, closed.local_addr()?).await;
    assert!(a.ok() && !b.ok());
    assert_eq!(a.detail, "127.0.0.1");
    assert!(b.ms > 0);
    Ok(())
}

#[tokio::test]
async fn family_measures_tcp_http_tls_and_silent_quic() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let http = TcpListener::bind("127.0.0.1:0").await?;
    let bad_tls = TcpListener::bind("127.0.0.1:0").await?;
    let silent = UdpSocket::bind("127.0.0.1:0").await?;
    let t = Target {
        tcp: tcp.local_addr()?.port(),
        http: http.local_addr()?.port(),
        https: bad_tls.local_addr()?.port(),
        quic: silent.local_addr()?.port(),
        ping: true,
        ..Target::from_name("probe.example")?
    };
    let serve = async {
        let (mut client, _) = http.accept().await?;
        let mut buf = [0; 1024];
        assert!(client.read(&mut buf).await? > 0);
        client
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await?;
        for _ in 0..2 {
            drop(bad_tls.accept().await?);
        }
        Ok::<_, anyhow::Error>(())
    };
    let mut s = Sample::default();
    let c = Settings {
        timeout: 1,
        ..Default::default()
    };
    let (served, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(serve, family(&t, &c, [127, 0, 0, 1].into(), &mut s))
    })
    .await?;
    served?;
    assert!(s.tests["tcp4"].ok());
    assert_eq!(s.tests["http4"].status, "warn");
    assert_eq!(s.tests["https4"].status, "fail");
    assert_eq!(s.tests["tls4"].status, "fail");
    assert_eq!(s.tests["quic4"].status, "unknown");
    assert!(matches!(
        s.tests["ping4"].status.as_str(),
        "ok" | "skip" | "unknown"
    ));
    Ok(())
}

fn tls_pair() -> Result<(rustls::ServerConfig, ClientConfig)> {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["probe.example".to_string()])?;
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
    let provider = tls_config().crypto_provider().clone();
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())?;
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone())?;
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok((server, client))
}

#[tokio::test]
async fn tls_uses_peer_expiration() -> Result<()> {
    let (server, client) = tls_pair()?;
    let incoming = TcpListener::bind("127.0.0.1:0").await?;
    let addr = incoming.local_addr()?;
    let accept = async {
        let (socket, _) = incoming.accept().await?;
        let _stream = tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(socket)
            .await?;
        Ok::<_, anyhow::Error>(())
    };
    let ((), report) = timeout(Duration::from_secs(5), async {
        tokio::try_join!(accept, tls_with("probe.example", addr, Arc::new(client)))
    })
    .await??;
    assert!(report.ok() && report.days.unwrap() > 14);
    Ok(())
}

#[tokio::test]
async fn local_http3_verifies_method_path_and_response() -> Result<()> {
    let (mut server, client) = tls_pair()?;
    server.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server)?;
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse()?,
    )?;
    let addr = endpoint.local_addr()?;
    let t = Target {
        path: "/health".into(),
        ..Target::from_name("probe.example")?
    };
    let serve = async {
        let conn = endpoint.accept().await.unwrap().await?;
        let mut h3 = h3::server::Connection::<_, axum::body::Bytes>::new(
            h3_quinn::Connection::new(conn.clone()),
        )
        .await?;
        let (req, mut stream) = h3.accept().await?.unwrap().resolve_request().await?;
        assert_eq!(req.method(), http::Method::GET);
        assert_eq!(req.uri().path(), "/health");
        stream
            .send_response(http::Response::builder().status(204).body(())?)
            .await?;
        stream.finish().await?;
        conn.closed().await;
        Ok::<_, anyhow::Error>(())
    };
    let ((), report) = timeout(Duration::from_secs(8), async {
        tokio::try_join!(serve, h3_with(&t, addr, client))
    })
    .await??;
    assert!(report.ok() && report.detail.contains("204"));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retries_filter_and_deduplicate_addresses_and_stop_when_offline() {
    let t = Target {
        tcp: 0,
        http: 0,
        https: 0,
        quic: 0,
        ping: false,
        ..Default::default()
    };
    let c = Settings {
        retries: 2,
        pause: 3,
        ..Default::default()
    };
    let calls = std::cell::Cell::new(0);
    let resolve = async |_: &Target, _: &Settings| {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            return vec![];
        }
        vec![
            Answer {
                server: "Keenetic".into(),
                status: "ok".into(),
                ips: vec![
                    [127, 0, 0, 1].into(),
                    [1, 1, 1, 1].into(),
                    [1, 1, 1, 1].into(),
                ],
                ..Default::default()
            },
            Answer {
                server: "External".into(),
                status: "ok".into(),
                ips: vec![[8, 8, 8, 8].into()],
                ..Default::default()
            },
        ]
    };
    let sample = run_with(&t, &c, true, resolve).await;
    assert_eq!(sample.tries, 2);
    assert_eq!(sample.state, "up");
    assert_eq!(sample.ips, [IpAddr::from([1, 1, 1, 1])]);
    let fail = async |_: &Target, _: &Settings| vec![];
    assert_eq!(run_with(&t, &c, false, fail).await.tries, 1);
    assert_eq!(run_with(&t, &c, true, fail).await.tries, 3);
}

#[tokio::test]
async fn ipv6_loopback_without_services() -> Result<()> {
    let addr: IpAddr = "::1".parse()?;
    let mut s = Sample::default();
    let t = Target {
        tcp: 0,
        http: 0,
        https: 0,
        quic: 0,
        ping: false,
        ..Default::default()
    };
    family(&t, &Settings::default(), addr, &mut s).await;
    assert!(s.tests.is_empty() || s.tests["ipv6"].status == "skip");
    Ok(())
}
