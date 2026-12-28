use super::*;
use crate::model::Test;

#[test]
fn offline_and_stale_checks_cannot_create_or_close_an_incident() -> Result<()> {
    let mut db = Db::open(Path::new(":memory:"))?;
    let t = Target::from_name("a.example")?;
    let mut s = Sample {
        ts: now() - 100,
        state: "down".into(),
        ..Default::default()
    };
    let c = Settings {
        failures: 1,
        ..Default::default()
    };
    assert!(db.result(&t, &s, &c, false)?.is_empty());
    assert!(db.update(t.clone(), None).is_err());
    db.add(vec![t.clone()])?;
    let mut stale = t.clone();
    stale.interval = 123;
    assert!(db.result(&stale, &s, &c, false)?.is_empty());
    assert!(db.latest(&t).is_none());
    for (state, offline, alerts) in [
        ("down", true, 0),
        ("down", false, 1),
        ("up", true, 0),
        ("partial", false, 0),
        ("up", false, 1),
        ("up", false, 0),
    ] {
        s.state = state.into();
        s.ts += 1;
        assert_eq!(db.result(&t, &s, &c, offline)?.len(), alerts);
    }
    assert_eq!(db.daily_counts(&t.name)?, (6, 3));
    Ok(())
}

#[test]
fn certificate_threshold_rearms_after_renewal_and_ip_change_is_audited() -> Result<()> {
    let mut db = Db::open(Path::new(":memory:"))?;
    let t = Target {
        https: 0,
        ..Target::from_name("a.example")?
    };
    db.add(vec![t.clone()])?;
    let c = Settings::default();
    let mut s = Sample {
        ts: now() - 20,
        state: "up".into(),
        ..Default::default()
    };
    s.tests.insert("http4".into(), Test::new("ok", 37, "200"));
    for (i, (days, count)) in [(15, 0), (14, 1), (12, 0), (90, 0), (7, 1)]
        .into_iter()
        .enumerate()
    {
        s.ts += 1;
        s.ips = vec![std::net::IpAddr::from([1, 1, 1, 1 + i as u8])];
        let mut cert = Test::new("ok", 2, "test");
        cert.days = Some(days);
        s.tests.insert("tls4".into(), cert);
        let notes = db.result(&t, &s, &c, false)?;
        assert_eq!(notes.len(), count);
        if count == 1 {
            assert!(notes[0].text.contains("Сертификат"));
        }
    }
    assert!(
        db.events()?
            .iter()
            .any(|e| e[2].as_str().unwrap().contains("Изменение IP"))
    );
    for period in [604800, 2592000] {
        let chart = serde_json::to_value(db.charts(&t.name, period)?)?;
        assert_eq!(chart["avg"], 37);
        assert_eq!(db.history(&t.name, period)?.total, 5);
    }
    Ok(())
}

#[test]
fn history_caps_include_the_open_incident() -> Result<()> {
    let mut db = Db::open(Path::new(":memory:"))?;
    db.add(vec![Target::from_name("a.example")?])?;
    let end = now() - 2;
    for i in 0..201 {
        let status = if i % 2 == 0 { "down" } else { "partial" };
        db.0.execute(
            "INSERT INTO samples VALUES('a.example',?,?,1,1,1,1,'','')",
            params![end - 200 + i, status],
        )?;
    }
    let h = serde_json::to_value(db.history("a.example", 3600)?)?;
    assert_eq!(h["total"], 201);
    assert_eq!(h["changes"].as_array().unwrap().len(), 150);
    assert_eq!(h["outages"].as_array().unwrap().len(), 80);
    assert_eq!(h["outages"][0], json!([end, null]));
    db.0.execute("INSERT INTO line VALUES(?,'unknown',NULL,NULL)", [end])?;
    assert_eq!(db.availability_at(7200, end)?["totals"], json!([0, 0, 0]));
    Ok(())
}

#[test]
fn exceeding_domain_limit_rolls_back_whole_batch() -> Result<()> {
    let mut db = Db::open(Path::new(":memory:"))?;
    db.add(
        (0..99)
            .map(|i| Target::from_name(&format!("n{i}.example")))
            .collect::<Result<Vec<_>>>()?,
    )?;
    assert!(
        db.add(vec![
            Target::from_name("one.example")?,
            Target::from_name("two.example")?
        ])
        .is_err()
    );
    assert_eq!(db.targets()?.len(), 99);
    Ok(())
}

#[test]
fn write_failures_leave_no_partial_incident() -> Result<()> {
    for fault in [
        "UPDATE sites SET fail=-1",
        "DROP TABLE outage_mail",
        "CREATE TRIGGER reject_state BEFORE UPDATE ON sites BEGIN SELECT RAISE(ABORT,'state'); END",
        "CREATE TRIGGER reject_sample BEFORE INSERT ON samples BEGIN SELECT RAISE(ABORT,'sample'); END",
        "CREATE TRIGGER reject_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'event'); END",
    ] {
        let mut db = Db::open(Path::new(":memory:"))?;
        let t = Target::from_name("a.example")?;
        db.add(vec![t.clone()])?;
        db.0.execute_batch(fault)?;
        let c = Settings {
            failures: 1,
            ..Default::default()
        };
        let sample = Sample {
            state: "down".into(),
            ts: now(),
            ..Default::default()
        };
        assert!(db.result(&t, &sample, &c, false).is_err(), "{fault}");
        assert!(db.latest(&t).is_none());
        assert_eq!(db.daily_counts(&t.name)?, (0, 0));
        assert!(db.events()?.is_empty());
    }
    Ok(())
}
