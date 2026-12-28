use super::*;
use crate::support::Fixture;
use tokio::time::{advance, timeout};

fn point(ok: bool) -> Test {
    Test::new(if ok { "ok" } else { "fail" }, 7, "local")
}

#[tokio::test(start_paused = true)]
async fn internet_threshold_recovery_and_restart() -> Result<()> {
    let mut f = Fixture::new()?;
    let app = f.app.clone();
    {
        let mut cfg = app.cfg.lock().unwrap();
        cfg.mail.enabled = true;
        cfg.failures = 2;
    }
    let mut changed = app.changes.subscribe();
    let (tx, rx) = mpsc::unbounded_channel::<[Test; 2]>();
    let rx = tokio::sync::Mutex::new(rx);
    let watch = tokio::spawn(monitor_connection(app.clone(), async move || {
        rx.lock().await.recv().await.unwrap()
    }));
    for (a, b, state, count) in [
        (true, true, "up", 0),
        (false, false, "down", 1),
        (true, false, "partial", 0),
        (false, false, "down", 1),
        (false, false, "down", 2),
        (false, false, "down", 3),
    ] {
        tx.send([point(a), point(b)]).unwrap();
        timeout(Duration::from_secs(65), changed.recv()).await??;
        let net = app.net.lock().unwrap();
        assert_eq!(net["status"], state);
        assert_eq!(net["fail"], count);
    }
    assert!(app.down());
    assert_eq!(app.db.lock().unwrap().flag("outage"), "1");
    assert!(f.mail.try_recv()?.text.contains("приостановлены"));
    assert!(f.mail.try_recv().is_err());
    watch.abort();
    let _ = watch.await;
    let resumed = tokio::spawn(monitor_connection(app.clone(), async || {
        [point(false), point(true)]
    }));
    timeout(Duration::from_secs(2), changed.recv()).await??;
    assert!(!app.down());
    assert_eq!(app.db.lock().unwrap().flag("outage"), "0");
    assert!(f.mail.try_recv()?.text.contains("восстановлена"));
    assert!(f.mail.try_recv().is_err());
    resumed.abort();
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn batches_retry_and_report_success_once() -> Result<()> {
    let f = Fixture::new()?;
    f.app.cfg.lock().unwrap().mail.enabled = true;
    let (tx, rx) = mpsc::channel(5);
    for text in ["first", "second"] {
        tx.try_send(Notice::from(text.to_string())).unwrap();
    }
    drop(tx);
    let attempts = Mutex::new(Vec::new());
    let start = tokio::time::Instant::now();
    send_batches(f.app.clone(), rx, async |_, body| {
        assert_eq!(body, "first\n\nsecond");
        let mut seen = attempts.lock().unwrap();
        seen.push(start.elapsed().as_secs());
        ensure!(seen.len() == 3, "temporary");
        Ok(())
    })
    .await;
    assert_eq!(*attempts.lock().unwrap(), [3, 33, 63]);
    let events = f.app.db.lock().unwrap().events()?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0][2], "Уведомление отправлено");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retries_recheck_preferences_and_keep_errors_private() -> Result<()> {
    let f = Fixture::new()?;
    let t = Target::from_name("mail.example")?;
    f.app.db.lock().unwrap().add(vec![t.clone()])?;
    f.app.cfg.lock().unwrap().mail.enabled = true;
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(Notice {
        text: "down".into(),
        outage: Some(t.name.clone()),
    })
    .unwrap();
    drop(tx);
    let calls = std::cell::Cell::new(0);
    send_batches(f.app.clone(), rx, async |_, _| {
        calls.set(calls.get() + 1);
        f.app.db.lock().unwrap().set_outage_mail(&t.name, false)?;
        anyhow::bail!("temporary")
    })
    .await;
    assert_eq!(calls.get(), 1);
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(Notice::from("private contents".to_string()))
        .unwrap();
    drop(tx);
    mailer(f.app.clone(), rx).await;
    let events = serde_json::to_string(&f.app.db.lock().unwrap().events()?)?;
    assert!(events.contains("Ошибка отправки"));
    assert!(!events.contains("private contents"));
    Ok(())
}

#[tokio::test]
async fn smtp_validation_and_message_envelope() -> Result<()> {
    let mut cfg = Mail::default();
    assert!(deliver(&cfg, "no credentials").await.is_err());
    cfg.from = "sender@example.org".into();
    cfg.to = "receiver@example.org".into();
    cfg.host = "smtp.example.org".into();
    cfg.sender_name = " Test Sender ".into();
    cfg.password = "fixture-secret".into();
    for port in [465, 587] {
        cfg.port = port;
        if port == 587 {
            cfg.login = "non-default".into();
        }
        let _mailer = transport(&cfg, &cfg.host)?;
        let msg = message(&cfg, "Report\nline two")?;
        assert_eq!(msg.envelope().from().unwrap().to_string(), cfg.from);
        assert_eq!(msg.envelope().to()[0].to_string(), cfg.to);
        let wire = String::from_utf8(msg.formatted())?;
        assert!(wire.contains("Test Sender"));
        assert!(!wire.contains(&cfg.password));
    }
    Ok(())
}

#[test]
fn daily_report_once_per_day_and_overflow_audit() -> Result<()> {
    let mut f = Fixture::new()?;
    let app = &f.app;
    let t = Target::from_name("daily.example")?;
    app.db.lock().unwrap().add(vec![t])?;
    app.cfg.lock().unwrap().mail.enabled = true;
    for hour in [8, 9, 9, 10, 33] {
        daily(app, &app.settings(), hour * 3600);
    }
    for _ in 0..2 {
        assert!(f.mail.try_recv()?.text.contains("daily.example"));
    }
    assert!(f.mail.try_recv().is_err());
    for _ in 0..9 {
        app.alert("test".to_string());
    }
    assert!(
        app.db
            .lock()
            .unwrap()
            .events()?
            .iter()
            .any(|e| e[2] == "Очередь уведомлений заполнена")
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn metrics_record_and_prune_expired_state() -> Result<()> {
    let f = Fixture::new()?;
    let app = &f.app;
    let peer = Peer {
        ip: [127, 0, 0, 1].into(),
        via_proxy: false,
    };
    app.failed.lock().unwrap().insert(peer, vec![now() - 400]);
    app.sessions
        .lock()
        .unwrap()
        .insert("old".into(), (peer, now() - 2));
    app.sessions
        .lock()
        .unwrap()
        .insert("active".into(), (peer, now() + 3600));
    app.queue
        .lock()
        .unwrap()
        .manual
        .insert("old".into(), now() - 60);
    std::fs::write(app.dir.join("fixture"), b"data")?;
    let mut changes = app.changes.subscribe();
    let worker = tokio::spawn(metrics(app.clone()));
    timeout(Duration::from_secs(15), changes.recv()).await??;
    worker.abort();
    assert!(app.failed.lock().unwrap().is_empty());
    assert!(app.queue.lock().unwrap().manual.is_empty());
    assert_eq!(app.sessions.lock().unwrap().len(), 1);
    assert!(app.resources.lock().unwrap()["disk"].as_u64().unwrap() > 4);
    assert_eq!(
        serde_json::to_value(app.db.lock().unwrap().usage(3600)?)?["samples"],
        1
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn manual_job_runs_first_and_obeys_parallel_limit() -> Result<()> {
    let f = Fixture::new()?;
    let app = &f.app;
    let a = Target::from_name("a.example")?;
    let mut b = Target::from_name("b.example")?;
    b.enabled = false;
    app.cfg.lock().unwrap().parallel = 1;
    app.db.lock().unwrap().add(vec![a.clone(), b.clone()])?;
    app.queue.lock().unwrap().requested.insert(b.name.clone());
    let mut changes = app.changes.subscribe();
    let worker = tokio::spawn(schedule(app.clone(), |app, t, c, now| {
        check_target(app, t, c, now, async move |_, _, online| {
            assert!(online);
            Sample {
                state: "up".into(),
                ts: now,
                ..Default::default()
            }
        })
    }));
    for _ in 0..2 {
        timeout(Duration::from_secs(2), changes.recv()).await??;
    }
    assert!(app.db.lock().unwrap().latest(&b).is_some());
    assert!(app.db.lock().unwrap().latest(&a).is_none());
    advance(Duration::from_secs(1)).await;
    for _ in 0..2 {
        timeout(Duration::from_secs(2), changes.recv()).await??;
    }
    worker.abort();
    assert!(app.db.lock().unwrap().latest(&a).is_some());
    let queue = app.queue.lock().unwrap();
    assert!(queue.requested.is_empty() && queue.running.is_empty());
    assert!(queue.due[&a.name] > now());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn disabled_mail_discards_an_already_queued_batch() -> Result<()> {
    let f = Fixture::new()?;
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(Notice::from("discard me".to_string())).unwrap();
    drop(tx);
    send_batches(f.app.clone(), rx, async |_, _| panic!("mail is disabled")).await;
    assert!(f.app.db.lock().unwrap().events()?.is_empty());
    Ok(())
}
