use super::*;
use crate::{
    github::regression::{replay, reply},
    support::Fixture,
};

tokio::task_local! {pub(super) static SERVICE: Report;}

fn active() -> Report {
    Report {
        version: VERSION.into(),
        previous: "0.1.0".into(),
        ..Default::default()
    }
}

fn binary() -> Vec<u8> {
    let mut bytes = vec![0u8; 100];
    bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
    bytes[18] = 183;
    bytes
}

fn release(ver: &str) -> Value {
    let sha = ring::digest::digest(&ring::digest::SHA256, &binary())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    json!({"tag_name":format!("v{ver}"),"draft":false,"prerelease":ver.contains("-beta."),
        "assets":[{"id":11,"name":BINARY,"state":"uploaded","size":100,"digest":format!("sha256:{sha}")}]})
}

fn list(ver: &str) -> reqwest::Response {
    reply(200, json!([release(ver)]).to_string())
}

#[test]
fn selects_highest_complete_release_in_any_order() {
    let mut draft = release("4.0.0");
    draft["draft"] = json!(true);
    let mut missing = release("5.0.0");
    missing["assets"] = json!([]);
    let mut rows = vec![
        release("1.11.0"),
        draft,
        release("1.12.0-beta.2"),
        release("1.9.9"),
        missing,
    ];
    for _ in 0..rows.len() {
        assert_eq!(choose(&rows, "stable", true).unwrap().version, "1.11.0");
        assert_eq!(
            choose(&rows, "beta", true).unwrap().version,
            "1.12.0-beta.2"
        );
        rows.rotate_left(1);
    }
}

#[test]
fn schedule_checks_boundaries_clock_and_mode() {
    let mut s = Store::default();
    s.policy.mode = "auto".into();
    for (m, ok) in [(179, false), (180, true), (299, true), (300, false)] {
        assert_eq!(s.policy.automatic(m * 60, 0), ok);
    }
    s.policy.start = 1380;
    s.policy.end = 90;
    for (m, ok) in [
        (1379, false),
        (1380, true),
        (1439, true),
        (0, true),
        (89, true),
        (90, false),
    ] {
        assert_eq!(s.policy.automatic(m * 60, 0), ok);
    }
    assert!(s.due());
    s.checked = now();
    assert!(!s.due());
    s.checked = now() + 180;
    assert!(s.due());
    s.policy.mode = "off".into();
    assert!(!s.due());
}

#[test]
fn corrupt_settings_require_confirmation_after_restart() -> Result<()> {
    let f = Fixture::new()?;
    new_install(&f.app.dir)?;
    let reopen = || Manager::open(&f.app.dir).unwrap().view(&f.app);
    assert_eq!(reopen()["policy"]["mode"], "auto");
    fs::write(f.app.dir.join(SETTINGS), "{")?;
    let view = reopen();
    assert_eq!(view["policy"]["mode"], "confirm");
    assert!(!view["error"].as_str().unwrap().is_empty());
    let mut s = Store::default();
    for n in 0..45 {
        s.record(&n.to_string());
    }
    assert_eq!(s.history.len(), 40);
    assert_eq!(s.history.last().unwrap().1, "5");
    Ok(())
}

#[tokio::test]
async fn auto_checks_install_only_once_and_preserve_pending_job() -> Result<()> {
    let mut f = Fixture::new()?;
    let a = &f.app;
    a.cfg.lock().unwrap().mail.enabled = true;
    {
        let mut s = a.upgrades.store.lock().unwrap();
        s.policy.mode = "auto".into();
        s.policy.start = s.policy.end;
    }
    SERVICE
        .scope(
            active(),
            replay(
                vec![list("999.0.0"), reply(200, binary())],
                run(a, "tick", &Value::Null),
            ),
        )
        .await?;
    assert_eq!(fs::read(a.dir.join(BINARY))?, binary());
    let job: Job = serde_json::from_slice(&fs::read(a.dir.join("dm-request"))?)?;
    assert!(!job.rollback && job.id != 0);
    assert_eq!(job.to, "999.0.0");
    assert_eq!(job.from, VERSION);
    assert!(f.mail.try_recv()?.text.contains("999.0.0"));
    assert!(run(a, "tick", &Value::Null).await.is_err());
    assert!(f.mail.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn rollback_needs_matching_backup_and_report_is_processed_once() -> Result<()> {
    let f = Fixture::new()?;
    let a = &f.app;
    let mut report = active();
    report.id = 21;
    report.message = "Restarted".into();
    {
        let mut s = a.upgrades.store.lock().unwrap();
        s.latest = choose(&[release(VERSION)], "stable", true);
        s.notified = VERSION.into();
        s.checked = now();
    }
    SERVICE
        .scope(report, async {
            assert!(
                run(a, "upgrade_rollback", &json!({"version":"0.2.0"}))
                    .await
                    .is_err()
            );
            assert!(idle(a));
            run(a, "upgrade_rollback", &json!({"version":"0.1.0"})).await
        })
        .await?;
    let job: Job = serde_json::from_slice(&fs::read(a.dir.join("dm-request"))?)?;
    assert!(job.rollback && job.to == "0.1.0");
    let store = a.upgrades.store.lock().unwrap();
    assert_eq!(store.history.len(), 1);
    assert!(store.notified.is_empty());
    Ok(())
}

#[tokio::test]
async fn failed_and_empty_checks_do_not_spam_notifications() -> Result<()> {
    let mut f = Fixture::new()?;
    let a = &f.app;
    a.cfg.lock().unwrap().mail.enabled = true;
    for _ in 0..2 {
        a.upgrades.store.lock().unwrap().checked = 0;
        assert!(
            replay(vec![reply(403, "")], run(a, "tick", &Value::Null))
                .await
                .is_err()
        );
    }
    assert!(f.mail.try_recv()?.text.contains("GitHub"));
    assert!(f.mail.try_recv().is_err());
    for r in [reply(200, "[]"), list(VERSION)] {
        a.upgrades.store.lock().unwrap().checked = 0;
        replay(vec![r], run(a, "upgrade_check", &Value::Null)).await?;
        assert_eq!(a.upgrades.view(a)["available"], false);
        assert!(run(a, "upgrade_check", &Value::Null).await.is_err());
    }
    assert_eq!(a.upgrades.view(a)["error"], "");
    Ok(())
}

#[tokio::test]
async fn reject_changed_size_digest_and_release_before_staging() -> Result<()> {
    for case in ["size", "digest", "version"] {
        let f = Fixture::new()?;
        let a = &f.app;
        let version = "999.0.0";
        let action = json!({"version":version});
        a.upgrades.store.lock().unwrap().latest = choose(&[release(version)], "stable", true);
        let mut damaged = binary();
        damaged[99] = 42;
        let (responses, reason) = match case {
            "size" => (vec![list(version), reply(200, "short")], "размер"),
            "digest" => (vec![list(version), reply(200, damaged)], "SHA-256"),
            _ => (vec![list("999.0.1")], "другая версия"),
        };
        let err = SERVICE
            .scope(
                active(),
                replay(responses, run(a, "upgrade_install", &action)),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains(reason), "{err}");
        assert!(idle(a) && !a.dir.join(BINARY).exists());
        assert!(run(a, "upgrade_install", &action).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn blocked_version_cannot_reinstall_automatically() -> Result<()> {
    let f = Fixture::new()?;
    let a = &f.app;
    let status = Report {
        blocked: "999.0.0".into(),
        ..active()
    };
    {
        let mut s = a.upgrades.store.lock().unwrap();
        s.policy.mode = "auto".into();
        s.policy.start = s.policy.end;
    }
    SERVICE
        .scope(
            status,
            replay(vec![list("999.0.0")], run(a, "tick", &Value::Null)),
        )
        .await?;
    assert!(idle(a) && !a.dir.join(BINARY).exists());
    assert_eq!(a.upgrades.view(a)["available"], true);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn worker_respects_lock_and_does_not_repeat_an_announcement() -> Result<()> {
    let mut f = Fixture::new()?;
    let a = &f.app;
    a.cfg.lock().unwrap().mail.enabled = true;
    {
        let _held = a.upgrades.gate.try_acquire()?;
        assert!(
            run(a, "tick", &Value::Null)
                .await
                .unwrap_err()
                .to_string()
                .contains("уже выполняется")
        );
    }
    for _ in 0..2 {
        a.upgrades.store.lock().unwrap().checked = 0;
        SERVICE
            .scope(
                active(),
                replay(vec![list("999.0.0")], async {
                    let elapsed =
                        tokio::time::timeout(Duration::from_secs(16), worker(a.clone())).await;
                    assert!(elapsed.is_err());
                }),
            )
            .await;
    }
    assert!(f.mail.try_recv()?.text.contains("999.0.0"));
    assert!(f.mail.try_recv().is_err());
    assert_eq!(a.upgrades.store.lock().unwrap().history.len(), 1);
    for value in [
        Value::Null,
        json!("bad"),
        json!({}),
        json!([{"name":BINARY,"state":"uploaded","size":0}]),
    ] {
        let mut row = release("1.0.0");
        row["assets"] = value;
        assert!(choose(&[row], "stable", true).is_none());
    }
    Ok(())
}

#[tokio::test]
async fn unattended_install_requires_current_service() -> Result<()> {
    let f = Fixture::new()?;
    let wrong = Report {
        version: "0.0.1".into(),
        ..active()
    };
    let result = SERVICE
        .scope(wrong, async { submit(&f.app, "999.0.0", false) })
        .await;
    assert!(result.is_err() && idle(&f.app));
    Ok(())
}
