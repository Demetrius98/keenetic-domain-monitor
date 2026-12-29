use super::*;

#[test]
fn public_addresses_exclude_reserved_ranges() -> Result<()> {
    for s in [
        "198.18.1.1",
        "198.19.255.255",
        "192.0.0.8",
        "192.88.99.1",
        "224.0.0.1",
        "2002::1",
        "2001:db8::1",
        "2001:1ff::1",
        "3fff:fff::1",
        "fe80::1",
    ] {
        assert!(!public(s.parse()?), "{s}");
    }
    for s in ["1.1.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888"] {
        assert!(public(s.parse()?), "{s}");
    }
    Ok(())
}

#[test]
fn time_window_and_settings_boundaries() -> Result<()> {
    let mut t = Target {
        start: 480,
        end: 540,
        ..Target::from_name("a.example")?
    };
    let mut cfg = Settings::default();
    assert_eq!(
        [479, 480, 539, 540].map(|m| t.active(m)),
        [false, true, true, false]
    );
    assert_eq!(t.every(&cfg), cfg.interval as i64);
    t.interval = 60;
    assert_eq!(t.every(&cfg), 60);
    t.enabled = false;
    assert!(!t.active(500));
    for path in ["x", "//bad.example", "/a#b", "/a b", "/a\\b"] {
        t.path = path.into();
        assert!(t.valid().is_err());
    }
    t.path = "/".into();
    t.group = "x".repeat(49);
    assert!(t.valid().is_err());
    t.group.clear();
    t.quic = 0;
    t.require_quic = true;
    assert!(t.valid().is_err());
    cfg.mail.port = 25;
    assert!(cfg.valid().is_err());
    Ok(())
}

#[test]
fn timing_prefers_successful_local_dns() {
    let mut s = Sample::default();
    for (label, state, ms) in [
        ("Other", "ok", 1),
        ("Keenetic", "error", 2),
        ("Keenetic", "ok", 17),
    ] {
        s.dns.push(Answer {
            server: label.into(),
            status: state.into(),
            ms,
            ..Default::default()
        });
    }
    assert_eq!(s.timing("dns"), Some(17));
    assert_eq!(s.timing("https"), None);
}

#[test]
fn malformed_accounts_are_rejected() -> Result<()> {
    let f = crate::support::Fixture::new()?;
    let path = f.app.dir.join("login.hash");
    for bytes in ["{", r#"{"username":"test","hash":"invalid"}"#] {
        save_private(&path, bytes.as_bytes())?;
        assert!(Account::load(&path).is_err());
    }
    Ok(())
}

#[test]
fn retention_defaults_and_limits() -> Result<()> {
    assert_eq!(Settings::default().days, 30);
    assert_eq!(toml::from_str::<Settings>("interval = 120")?.days, 30);
    for days in [1, 30, 90, 365] {
        let cfg: Settings = toml::from_str(&format!("days = {days}"))?;
        assert_eq!(cfg.days, days);
        cfg.valid()?;
    }
    for days in [-1, 0, 366] {
        assert!(
            Settings {
                days,
                ..Default::default()
            }
            .valid()
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn retention_grace_resets_only_for_a_different_shorter_target() -> Result<()> {
    let mut cfg = Settings::default();
    let start = 1_800_000_000;
    cfg.retention_grace = cfg.grace_for(7, start);
    cfg.days = 7;
    cfg.valid()?;
    let saved: Settings = toml::from_str(&toml::to_string(&cfg)?)?;
    assert_eq!(saved.retention_grace, cfg.retention_grace);
    assert_eq!(saved.active_days(), 30);
    assert_eq!(saved.grace_for(7, start + 123), saved.retention_grace);
    for days in [1, 14, 29] {
        let next = saved.grace_for(days, start + 123).unwrap();
        assert_eq!(next.previous_days, 30);
        assert_eq!(next.apply_at, start + 123 + 259_200);
    }
    for days in [30, 31, 365] {
        assert_eq!(saved.grace_for(days, start + 456), None);
    }
    for (previous_days, apply_at) in [(30, 0), (366, start), (7, start), (6, start)] {
        cfg.retention_grace = Some(RetentionGrace {
            previous_days,
            apply_at,
        });
        assert!(cfg.valid().is_err());
    }
    Ok(())
}
