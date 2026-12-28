//! Offline installer. The network-facing web service cannot specify paths or commands.
#[path = "../github.rs"]
mod github;
#[path = "../release.rs"]
mod release;
use anyhow::{Context, Result, bail, ensure};
use release::*;
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    net::TcpStream,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const FILES: &[&str] = &["monitor.db", "monitor.db-wal", "config.toml", "login.hash"];
const UID: u32 = 38687;
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn durable(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension("part");
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.set_permissions(Permissions::from_mode(mode))?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    File::open(path.parent().unwrap())?.sync_all()?;
    Ok(())
}
fn read_owned(p: &Path, owner: u32) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.uid() == owner && m.nlink() == 1,
        "Недопустимый файл"
    );
    Ok(f)
}
fn small(p: &Path, owner: u32, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_owned(p, owner)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "Превышен размер файла");
    Ok(bytes)
}
fn copy(f: &mut File, target: &Path, mode: u32, owner: Option<u32>) -> Result<()> {
    // All destinations are in a root-owned directory, even during restoration.
    let mut dest = File::create(target)?;
    let len = f.metadata()?.len();
    let saved = io::copy(&mut f.take(len), &mut dest)?;
    ensure!(saved == len, "Неполная резервная копия");
    dest.set_permissions(Permissions::from_mode(mode))?;
    if let Some(uid) = owner {
        if unsafe { libc::geteuid() } == 0 {
            ensure!(
                unsafe { libc::fchown(dest.as_raw_fd(), uid, uid) } == 0,
                "Ошибка прав"
            )
        }
    }
    dest.sync_all()?;
    Ok(())
}
fn health(port: u16, expected: &str) -> Result<()> {
    let timeout = Duration::from_secs(2);
    let mut stream = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write!(
        stream,
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.take(8192).read_to_string(&mut response)?;
    ensure!(
        response.starts_with("HTTP/1.1 200 ")
            && response.split_once("\r\n\r\n").map(|x| x.1) == Some(expected),
        "Программа не прошла самопроверку"
    );
    Ok(())
}
struct Installer {
    data: PathBuf,
    root: PathBuf,
    app: PathBuf,
    service: PathBuf,
    public: PathBuf,
    uid: u32,
    port: u16,
}
impl Installer {
    fn priv_path(&self, name: &str) -> PathBuf {
        self.root.join("private").join(name)
    }
    fn status(&self, info: &Report) -> Result<()> {
        durable(
            &self.root.join("status.json"),
            &serde_json::to_vec(info)?,
            0o644,
        )
    }
    fn svc(&self, verb: &str) -> Result<()> {
        ensure!(
            Command::new(&self.service)
                .env_clear()
                .arg(verb)
                .status()?
                .success(),
            "Служба не выполнила команду {verb}"
        );
        Ok(())
    }
    fn ready(&self, ver: &str) -> Result<()> {
        for _ in 0..10 {
            if health(self.port, ver).is_ok() {
                sleep(Duration::from_secs(2));
                return health(self.port, ver);
            }
            sleep(Duration::from_millis(800))
        }
        bail!("Новая версия не запустилась")
    }
    fn prepare(&self, j: &Job, r: &Report) -> Result<()> {
        ensure!(
            j.id != 0 && version(&j.from).is_some() && version(&j.to).is_some(),
            "Неверная версия"
        );
        ensure!(j.from == r.version, "Установленная версия изменилась");
        let tmp = self.priv_path("candidate");
        if j.rollback {
            ensure!(j.to == r.previous, "Нет резервной версии");
            copy(
                &mut File::open(self.priv_path("previous"))?,
                &tmp,
                0o755,
                None,
            )?;
        } else {
            ensure!(
                version(&j.to) > version(&j.from),
                "Установка более ранней версии запрещена"
            );
            let bytes = small(&self.data.join(BINARY), self.uid, LIMIT)?;
            if github::enrollment(&self.root, &self.public) {
                check_github(&j.to, &bytes)?;
            } else {
                let sig = small(&self.data.join(SIG), self.uid, 64)?;
                verify(&fs::read(&self.public)?, &j.to, &bytes, &sig)?;
            }
            durable(&tmp, &bytes, 0o755)?;
        }
        // Leave space for the backup and a full recovery even if the new DB grows.
        self.check_space()?;
        health(self.port, &j.from)?;
        copy(
            &mut File::open(&self.app)?,
            &self.priv_path("original"),
            0o755,
            None,
        )?;
        Ok(())
    }
    fn check_space(&self) -> Result<()> {
        let root = std::ffi::CString::new(self.root.as_os_str().as_encoded_bytes())?;
        let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        ensure!(
            unsafe { libc::statvfs(root.as_ptr(), info.as_mut_ptr()) } == 0,
            "Не удалось проверить свободное место"
        );
        let info = unsafe { info.assume_init() };
        let available = u128::from(info.f_bavail) * u128::from(info.f_frsize);
        let mut needed = 2 * u128::from(self.app.metadata()?.len()) + 16 * 1024 * 1024;
        for name in FILES {
            if let Ok(f) = self.data.join(name).symlink_metadata() {
                needed += 2 * u128::from(f.len())
            }
        }
        ensure!(
            available > needed,
            "Недостаточно места для резервной копии и восстановления"
        );
        Ok(())
    }
    fn backup(&self) -> Result<()> {
        for name in FILES {
            let p = self.data.join(name);
            let dst = self.priv_path(name);
            if *name == "monitor.db-wal" && !p.try_exists()? {
                if dst.exists() {
                    fs::remove_file(dst)?
                }
                continue;
            }
            copy(&mut read_owned(&p, self.uid)?, &dst, 0o600, None)?;
        }
        Ok(())
    }
    fn restore(&self) -> Result<()> {
        for name in FILES {
            let src = self.priv_path(name);
            let dst = self.data.join(name);
            if !src.exists() && *name == "monitor.db-wal" {
                if dst.exists() {
                    fs::remove_file(dst)?
                }
                continue;
            }
            let tmp = self.priv_path("restore");
            copy(&mut File::open(src)?, &tmp, 0o600, Some(self.uid))?;
            fs::rename(tmp, dst)?;
        }
        let shm = self.data.join("monitor.db-shm");
        if shm.exists() {
            fs::remove_file(shm)?
        }
        let tmp = self.priv_path("restore");
        copy(
            &mut File::open(self.priv_path("original"))?,
            &tmp,
            0o755,
            None,
        )?;
        fs::rename(tmp, &self.app)?;
        File::open(&self.data)?.sync_all()?;
        File::open(self.app.parent().unwrap())?.sync_all()?;
        Ok(())
    }
    fn recover(&self, j: &Job, r: &mut Report) -> Result<()> {
        self.svc("stop")?;
        self.restore()?;
        self.svc("start")?;
        self.ready(&j.from)?;
        r.version = j.from.clone();
        r.id = j.id;
        r.ts = now();
        r.blocked = j.to.clone();
        r.message = format!(
            "Установка {} прервана. Восстановлена версия {} и её данные.",
            j.to, j.from
        );
        self.status(r)?;
        fs::remove_file(self.priv_path("pending"))?;
        Ok(())
    }
    fn apply(&self, j: &Job, r: &mut Report) -> Result<()> {
        self.prepare(j, r)?;
        self.svc("stop")?;
        if let Err(e) = self
            .backup()
            .and_then(|_| durable(&self.priv_path("pending"), &serde_json::to_vec(j)?, 0o600))
        {
            self.svc("start")?;
            return Err(e.context("Резервная копия не создана"));
        }
        let launch = || -> Result<()> {
            fs::rename(self.priv_path("candidate"), &self.app)?;
            File::open(self.app.parent().unwrap())?.sync_all()?;
            self.svc("start")?;
            self.ready(&j.to)?;
            Ok(())
        };
        if let Err(e) = launch() {
            eprintln!("Проверка запуска: {e}");
            return self.recover(j, r);
        }
        r.version = j.to.clone();
        r.previous = j.from.clone();
        r.id = j.id;
        r.ts = now();
        r.blocked = if j.rollback {
            j.from.clone()
        } else {
            String::new()
        };
        r.message = if j.rollback {
            format!("Возврат с {} на {}. Данные сохранены.", j.from, j.to)
        } else {
            format!(
                "Установлена версия {}. Предыдущая версия — {}.",
                j.to, j.from
            )
        };
        // A completed report commits the transaction. Finalization can be repeated on boot.
        self.status(r)?;
        self.finish()
    }
    fn finish(&self) -> Result<()> {
        let original = self.priv_path("original");
        if original.exists() {
            fs::rename(original, self.priv_path("previous"))?
        }
        fs::remove_file(self.priv_path("pending"))?;
        Ok(())
    }
    fn cleanup(&self) {
        for name in [BINARY, SIG, "dm-request"] {
            let _ = fs::remove_file(self.data.join(name));
        }
    }
    fn cycle(&self) -> Result<()> {
        let request = self.data.join("dm-request");
        let pending = self.priv_path("pending");
        if !request.exists() && !pending.exists() {
            return Ok(());
        }
        let mut r = report(&self.root).context("Нет статуса службы")?;
        if pending.exists() {
            let j: Job = serde_json::from_slice(&fs::read(&pending)?)?;
            if r.id == j.id && r.version == j.to {
                self.finish()?
            } else {
                self.recover(&j, &mut r)?
            }
            self.cleanup();
            return Ok(());
        }
        let Ok(j) =
            small(&request, self.uid, 1024).and_then(|b| Ok(serde_json::from_slice::<Job>(&b)?))
        else {
            self.cleanup();
            bail!("Неверное задание")
        };
        if j.id != r.id {
            if let Err(e) = self.apply(&j, &mut r) {
                if pending.exists() {
                    return Err(e);
                }
                r.message = format!("Установка отменена. {e}");
                r.id = j.id;
                r.ts = now();
                if version(&j.to).is_some() {
                    r.blocked = j.to
                }
                self.status(&r)?;
            }
        }
        self.cleanup();
        Ok(())
    }
}
fn check_github(ver: &str, bytes: &[u8]) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(github::verify_release(ver, bytes))
}
fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--check-github") {
        let args: Vec<_> = std::env::args().skip(2).collect();
        ensure!(args.len() == 2, "--check-github VERSION FILE");
        check_github(&args[0], &fs::read(&args[1])?)?;
        println!("GitHub, версия, архитектура и SHA-256 подтверждены");
        return Ok(());
    }

    if std::env::args().nth(1).as_deref() == Some("--verify") {
        let args: Vec<_> = std::env::args_os().skip(2).collect();
        ensure!(
            args.len() == 4,
            "--verify VERSION PUBLIC_KEY BINARY SIGNATURE"
        );
        verify(
            &fs::read(&args[1])?,
            args[0].to_str().unwrap_or_default(),
            &fs::read(&args[2])?,
            &fs::read(&args[3])?,
        )?;
        println!("Подпись и архитектура подтверждены");
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("dm-updater {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    ensure!(
        cfg!(target_os = "linux") && unsafe { libc::geteuid() } == 0,
        "Служба для Entware"
    );
    unsafe {
        libc::umask(0o077);
    }
    let i = Installer {
        data: DATA.into(),
        root: CONTROL.into(),
        app: "/opt/bin/domain-monitor".into(),
        service: "/opt/etc/init.d/S95domain-monitor".into(),
        public: KEY.into(),
        uid: UID,
        port: 8787,
    };
    for dir in [&i.root, &i.root.join("private")] {
        let m = dir.symlink_metadata()?;
        ensure!(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "Некорректные права службы"
        )
    }
    let secret_dir = i.root.join("private").metadata()?;
    ensure!(
        secret_dir.mode() & 0o077 == 0,
        "Резервные копии должны быть доступны только root"
    );
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(i.root.join("running"))?;
    lock.set_permissions(Permissions::from_mode(0o644))?;
    ensure!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "Служба уже работает"
    );
    if !i.root.join("status.json").exists() {
        i.status(&Report {
            version: env!("CARGO_PKG_VERSION").into(),
            ..Report::default()
        })?;
    }
    loop {
        if let Err(e) = i.cycle() {
            eprintln!("Обновление: {e}");
            sleep(Duration::from_secs(30))
        }
        sleep(Duration::from_secs(5))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        digest,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use std::net::TcpListener;
    #[test]
    fn transaction_and_rollback() -> Result<()> {
        // Stub service never executes the candidate.
        let root = std::env::temp_dir().join(format!("dm-fixture-{:016x}", rand::random::<u64>()));
        fs::create_dir(&root)?;
        fs::set_permissions(&root, Permissions::from_mode(0o700))?;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let test = Installer {
            data: root.join("data"),
            app: root.join("app"),
            service: root.join("service"),
            public: root.join("pub"),
            uid: unsafe { libc::geteuid() },
            port: listener.local_addr()?.port(),
            root: root.clone(),
        };
        fs::create_dir(&test.data)?;
        fs::create_dir(test.priv_path(""))?;
        for name in FILES {
            fs::write(test.data.join(name), b"before")?
        }
        fs::write(&test.app, b"0.4.0")?;
        durable(&test.service,b"#!/bin/sh\ncd \"$(/usr/bin/dirname \"$0\")\" || exit 2\nif [ \"$1\" = start ] && [ -f fail ]; then\n /bin/rm fail\n echo changed >data/monitor.db\n exit 1\nfi\nexit 0\n",0o755)?;
        let app = test.app.clone();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut buf = [0; 2048];
                let mut n = 0;
                while !buf[..n].ends_with(b"\r\n\r\n") {
                    let k = s.read(&mut buf[n..]).unwrap_or_default();
                    if k == 0 {
                        return;
                    }
                    n += k;
                }
                let bytes = fs::read(&app).unwrap();
                let version =
                    if bytes.starts_with(b"\x7fELF") && app.with_file_name("unhealthy").exists() {
                        "0.0.0"
                    } else if bytes.starts_with(b"\x7fELF") {
                        "0.4.1"
                    } else {
                        "0.4.0"
                    };
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n{version}"
                );
            }
        });
        let key = Ed25519KeyPair::from_seed_unchecked(&rand::random::<[u8; 32]>()).unwrap();
        fs::write(&test.public, key.public_key().as_ref())?;
        test.status(&Report {
            version: "0.4.0".into(),
            ..Report::default()
        })?;
        let submit = |id: u64, rollback: bool, tamper: bool| -> Result<()> {
            let (from, to) = if rollback {
                ("0.4.1", "0.4.0")
            } else {
                ("0.4.0", "0.4.1")
            };
            let job = Job {
                id,
                from: from.into(),
                to: to.into(),
                rollback,
            };
            if !rollback {
                let mut bytes = [0u8; 128];
                bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
                bytes[18] = 183;
                let mut payload = b"domain-monitor-aarch64\n0.4.1\n".to_vec();
                payload.extend(digest::digest(&digest::SHA256, &bytes).as_ref());
                if tamper {
                    bytes[100] = 1
                }
                fs::write(test.data.join(SIG), key.sign(&payload).as_ref())?;
                fs::write(test.data.join(BINARY), bytes)?;
            }
            fs::write(test.data.join("dm-request"), serde_json::to_vec(&job)?)?;
            test.cycle()?;
            ensure!(!test.data.join("dm-request").exists(), "pending job");
            Ok(())
        };
        // A failed backup must restart the unchanged version without a pending job.
        fs::remove_file(test.data.join("config.toml"))?;
        submit(11, false, false)?;
        assert!(
            report(&root)
                .unwrap()
                .message
                .contains("Резервная копия не создана")
        );
        assert_eq!(fs::read(&test.app)?, b"0.4.0");
        assert!(!test.priv_path("pending").exists());
        fs::write(test.data.join("config.toml"), b"before")?;
        // A running process that reports the wrong version must roll back too.
        fs::write(root.join("unhealthy"), b"")?;
        submit(10, false, false)?;
        assert_eq!(report(&root).unwrap().blocked, "0.4.1");
        assert_eq!(fs::read(&test.app)?, b"0.4.0");
        assert_eq!(fs::read(test.data.join("monitor.db"))?, b"before");
        assert!(!test.priv_path("pending").exists());
        fs::remove_file(root.join("unhealthy"))?;
        submit(1, false, true)?;
        assert!(report(&root).unwrap().message.contains("Подпись"));
        assert_eq!(fs::read(&test.app)?, b"0.4.0");
        fs::write(root.join("fail"), b"")?;
        submit(2, false, false)?;
        assert!(report(&root).unwrap().message.contains("Восстановлена"));
        assert_eq!(fs::read(test.data.join("monitor.db"))?, b"before");
        assert_eq!(fs::read(&test.app)?, b"0.4.0");
        submit(3, false, false)?;
        assert_eq!(report(&root).unwrap().version, "0.4.1");
        fs::write(test.data.join("monitor.db"), b"new measurements")?;
        submit(4, true, false)?;
        let last = report(&root).unwrap();
        assert_eq!(last.version, "0.4.0");
        assert_eq!(last.blocked, "0.4.1");
        assert_eq!(fs::read(test.data.join("monitor.db"))?, b"new measurements");
        let job = Job {
            id: 5,
            from: "0.4.0".into(),
            to: "0.4.1".into(),
            rollback: false,
        };
        fs::copy(&test.app, test.priv_path("original"))?;
        test.backup()?;
        fs::write(test.priv_path("pending"), serde_json::to_vec(&job)?)?;
        fs::write(&test.app, b"unconfirmed")?;
        fs::write(test.data.join("monitor.db"), b"incomplete")?;
        test.cycle()?;
        assert_eq!(fs::read(&test.app)?, b"0.4.0");
        assert_eq!(fs::read(test.data.join("monitor.db"))?, b"new measurements");
        // A durable success report wins over the remaining pending marker.
        let mut committed = report(&root).unwrap();
        committed.id = job.id;
        committed.version = job.to.clone();
        test.status(&committed)?;
        fs::write(test.priv_path("pending"), serde_json::to_vec(&job)?)?;
        fs::write(test.priv_path("original"), b"old version")?;
        fs::write(&test.app, b"committed")?;
        test.cycle()?;
        assert_eq!(fs::read(&test.app)?, b"committed");
        assert_eq!(fs::read(test.priv_path("previous"))?, b"old version");
        assert!(!test.priv_path("pending").exists());
        // An absent WAL must not bring a stale sidecar back on recovery.
        fs::remove_file(test.data.join("monitor.db-wal"))?;
        test.backup()?;
        assert!(!test.priv_path("monitor.db-wal").exists());
        for name in ["monitor.db-wal", "monitor.db-shm"] {
            fs::write(test.data.join(name), b"stale")?;
        }
        fs::copy(&test.app, test.priv_path("original"))?;
        test.restore()?;
        for name in ["monitor.db-wal", "monitor.db-shm"] {
            assert!(!test.data.join(name).exists());
        }
        // Repeating after cleanup must also work when neither side has a WAL.
        test.backup()?;
        test.restore()?;
        assert_eq!(fs::read(&test.app)?, b"committed");
        // An unreadable backup must never replace a working executable.
        fs::remove_file(test.priv_path("original"))?;
        fs::create_dir(test.priv_path("original"))?;
        fs::write(test.priv_path("original/invalid"), b"bad")?;
        assert!(test.restore().is_err());
        assert_eq!(fs::read(&test.app)?, b"committed");
        for invalid in [vec![0; 1025], b"invalid".to_vec()] {
            fs::write(test.data.join("dm-request"), invalid)?;
            assert!(test.cycle().is_err());
            assert!(!test.data.join("dm-request").exists());
        }
        test.cycle()?;
        drop(TcpStream::connect(("127.0.0.1", test.port))?);
        handle.join().unwrap();
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
