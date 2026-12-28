use crate::{
    db::{Db, Notice},
    engine::{App, State},
    model::Account,
    upgrade::Manager,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::sync::{Semaphore, broadcast, mpsc};

pub struct Fixture {
    pub app: State,
    pub mail: mpsc::Receiver<Notice>,
    dir: PathBuf,
}
impl Fixture {
    pub fn new() -> anyhow::Result<Self> {
        let dir = std::env::temp_dir().join(format!("dm-test-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir)?;
        let (sender, mail) = mpsc::channel(8);
        let app = Arc::new(App {
            dir: dir.clone(),
            db: Mutex::new(Db::open(Path::new(":memory:"))?),
            cfg: Default::default(),
            queue: Default::default(),
            account: Mutex::new(Account {
                username: "monitor".into(),
                hash: String::new(),
            }),
            reader: Arc::new(Semaphore::new(1)),
            sessions: Default::default(),
            failed: Default::default(),
            login_gate: Semaphore::new(1),
            testing: Semaphore::new(1),
            upgrades: Manager::open(&dir)?,
            changes: broadcast::channel(16).0,
            email: sender,
            net: Default::default(),
            resources: Default::default(),
            lan: [192, 168, 1, 1].into(),
            tls_port: 8787,
            test_mode: false,
        });
        Ok(Self { app, mail, dir })
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
