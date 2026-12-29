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

#[tokio::test]
async fn retention_shortening_waits_until_deadline_then_prunes_once() -> Result<()> {
    let f = Fixture::new()?;
    let app = &f.app;
    let t = Target::from_name("history.example")?;
    {
        let mut db = app.db.lock().unwrap();
        db.add(vec![t.clone()])?;
        for ts in [now() - 10 * 86400, now() - 60] {
            let mut sample = Sample {
                ts,
                state: "up".into(),
                ..Default::default()
            };
            sample
                .tests
                .insert("https4".into(), Test::new("ok", 21, "OK"));
            db.result(&t, &sample, &Settings::default(), false)?;
            db.record_usage(ts, Some(1.), Some(100), 200)?;
            db.0.execute("INSERT INTO line VALUES(?,'up',1,2)", [ts])?;
            db.0.execute("INSERT INTO events VALUES(?,'site','test')", [ts])?;
        }
    }
    let count = |table: &str| -> Result<i64> {
        Ok(app.db.lock().unwrap().0.query_row(
            &format!("SELECT COUNT(*) FROM {table}"),
            [],
            |r| r.get(0),
        )?)
    };
    let check = |expected| -> Result<()> {
        for table in [
            "samples",
            "https_results",
            "app_usage",
            "line",
            "events WHERE name='site'",
        ] {
            assert_eq!(count(table)?, expected, "{table}");
        }
        assert_eq!(
            app.db.lock().unwrap().latest(&t).unwrap().timing("https"),
            Some(21)
        );
        Ok(())
    };
    let before = now();
    for days in [60, 60, 7, 7] {
        call(
            app.clone(),
            json!({"action":"schedule","settings":{"days":days}}),
        )
        .await?;
        assert_eq!(app.settings().days, days);
        check(2)?;
    }
    let grace = app.settings().retention_grace.unwrap();
    assert_eq!(grace.previous_days, 60);
    assert!((before + 259_200..=now() + 259_200).contains(&grace.apply_at));
    app.maintain_history(grace.apply_at - 1, true)?;
    check(2)?;
    app.maintain_history(grace.apply_at, false)?;
    check(1)?;
    assert!(app.settings().retention_grace.is_none());
    assert_eq!(app.settings().active_days(), 7);
    app.maintain_history(grace.apply_at + 60, false)?;
    call(
        app.clone(),
        json!({"action":"settings","settings":{"days":30}}),
    )
    .await?;
    assert!(app.settings().retention_grace.is_none());
    check(1)?;
    Ok(())
}

#[tokio::test]
async fn retention_never_commits_a_partial_cleanup() -> Result<()> {
    for fault in ["config", "delete", "commit"] {
        let f = Fixture::new()?;
        let app = &f.app;
        let file = app.dir.join("config.toml");
        call(
            app.clone(),
            json!({"action":"schedule","settings":{"days":1}}),
        )
        .await?;
        let grace = app.settings().retention_grace.unwrap();
        let original = std::fs::read(&file)?;
        {
            let db = app.db.lock().unwrap();
            db.0.execute_batch(
                "INSERT INTO events VALUES(1,'test','saved');
                INSERT INTO line VALUES(1,'up',1,2);",
            )?;
            match fault {
                "config" => std::fs::create_dir(app.dir.join("config.new"))?,
                "delete" => db.0.execute_batch(
                    "CREATE TRIGGER deny_cleanup BEFORE DELETE ON line
                    BEGIN SELECT RAISE(ABORT,'rollback'); END;",
                )?,
                _ => db.0.execute_batch(
                    "CREATE TABLE deferred_check(name TEXT REFERENCES sites(name)
                    DEFERRABLE INITIALLY DEFERRED);
                    CREATE TRIGGER fail_commit AFTER DELETE ON line
                    BEGIN INSERT INTO deferred_check VALUES('missing.example'); END;",
                )?,
            }
        }
        assert!(
            app.maintain_history(grace.apply_at, false).is_err(),
            "{fault}"
        );
        assert_eq!(app.settings().active_days(), 30);
        assert_eq!(app.settings().retention_grace, Some(grace));
        assert_eq!(std::fs::read(&file)?, original);
        let db = app.db.lock().unwrap();
        assert_eq!(db.events()?.len(), 1);
        assert_eq!(
            db.0.query_row("SELECT COUNT(*) FROM line", [], |r| r.get::<_, u32>(0))?,
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn retention_cancellation_preserves_history_and_rejects_stale_requests() -> Result<()> {
    let f = Fixture::new()?;
    let app = &f.app;
    let stamp = now();
    {
        let db = app.db.lock().unwrap();
        for age in [12, 40] {
            db.0.execute(
                "INSERT INTO events VALUES(?,'test','saved')",
                [stamp - age * 86400],
            )?;
        }
    }
    call(
        app.clone(),
        json!({"action":"schedule","settings":{"days":7}}),
    )
    .await?;
    let deadline = app.settings().retention_grace.unwrap().apply_at;
    app.maintain_history(deadline - 1, true)?;
    assert_eq!(app.db.lock().unwrap().events()?.len(), 1);
    let cancel =
        json!({"action":"cancel_retention","previous_days":7,"previous_apply_at":deadline});
    call(app.clone(), cancel.clone()).await?;
    assert!(call(app.clone(), cancel).await.is_err());
    app.maintain_history(deadline, true)?;
    assert_eq!(app.settings().days, 30);
    assert!(app.settings().retention_grace.is_none());
    assert_eq!(app.db.lock().unwrap().events()?.len(), 1);
    Ok(())
}
