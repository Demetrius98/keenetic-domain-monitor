use super::*;
use crate::support::Fixture;

#[test]
fn session_is_bound_to_source_expiry_and_cookie_name() -> Result<()> {
    let f = Fixture::new()?;
    let lan = Peer {
        ip: [192, 168, 1, 20].into(),
        via_proxy: false,
    };
    let proxy = Peer {
        via_proxy: true,
        ..lan
    };
    let other = Peer {
        ip: [192, 168, 1, 21].into(),
        ..lan
    };
    let mut h = HeaderMap::new();
    h.insert(
        header::COOKIE,
        "x=y; dm_session=local; __Host-kdm=remote".parse()?,
    );
    assert_eq!(token(&h, lan), "local");
    assert_eq!(token(&h, proxy), "remote");
    assert_eq!(lan.secure(), "; Secure");
    f.app
        .sessions
        .lock()
        .unwrap()
        .insert("local".into(), (lan, now() + 60));
    assert!(valid(&f.app, lan, "local"));
    for p in [proxy, other] {
        assert!(!valid(&f.app, p, "local"));
    }
    f.app
        .sessions
        .lock()
        .unwrap()
        .insert("local".into(), (lan, now()));
    assert!(!valid(&f.app, lan, "local"));
    for _ in 0..6 {
        assert!(attempt(&f.app, lan));
    }
    assert!(!attempt(&f.app, lan));
    assert!(attempt(&f.app, other));
    assert!(attempt(&f.app, proxy));
    Ok(())
}

#[tokio::test]
async fn busy_mail_and_login_operations_do_not_overlap() -> Result<()> {
    let f = Fixture::new()?;
    let a = &f.app;
    let cmd = json!({"action":"mailtest"});
    assert!(
        call(a.clone(), cmd.clone())
            .await
            .unwrap_err()
            .to_string()
            .contains("пароль")
    );
    let _guard = a.testing.try_acquire()?;
    assert!(
        call(a.clone(), cmd)
            .await
            .unwrap_err()
            .to_string()
            .contains("уже")
    );
    let peer = Peer {
        ip: [127, 0, 0, 1].into(),
        via_proxy: false,
    };
    let _login = a.login_gate.try_acquire()?;
    let r = login(Shared(a.clone()), Extension(peer), Json(json!({}))).await;
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}

#[tokio::test]
async fn sse_refresh_is_suppressed_when_the_session_expires() -> Result<()> {
    let f = Fixture::new()?;
    let a = &f.app;
    let peer = Peer {
        ip: [127, 0, 0, 1].into(),
        via_proxy: false,
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, "dm_session=local".parse()?);
    a.sessions
        .lock()
        .unwrap()
        .insert("local".into(), (peer, now() + 60));
    let response = sse(Shared(a.clone()), Extension(peer), headers).await;
    let mut stream = response.into_body().into_data_stream();
    a.notify();
    let data = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await?
        .unwrap()?;
    assert!(std::str::from_utf8(&data)?.contains("refresh"));
    a.sessions.lock().unwrap().clear();
    a.notify();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await?
            .is_none()
    );
    Ok(())
}
