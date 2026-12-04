//! Opt-in release timings with disposable data and an in-memory provider.

use crate::{
    desktop::{
        context::{Session, navigate},
        runtime,
        session::Screen,
        view_test_support::{mounted, update},
        workspace::{Destination, Unlocked},
    },
    records::entry::Entry,
    sync::{
        protocol::Hash,
        scheduler::{SpaceSync, Status},
        transport::{Page, Storage, StorageFactory, TransportError},
    },
    vault::{
        KdfParams, ProfileStore, ProviderConfiguration, SharedProfile, witness::MemoryWitness,
    },
};
use dioxus::prelude::*;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Default)]
struct Memory(Arc<Mutex<BTreeMap<Hash, Vec<u8>>>>);

impl StorageFactory for Memory {
    fn connect(&self) -> Result<Box<dyn Storage + Send>, TransportError> {
        Ok(Box::new(self.clone()))
    }
}

impl Storage for Memory {
    fn list(&mut self, _: Hash, _: Option<&str>) -> Result<Page, TransportError> {
        Ok(Page {
            objects: self.0.lock().unwrap().keys().copied().collect(),
            next: None,
        })
    }

    fn get(&mut self, _: Hash, hash: Hash) -> Result<Vec<u8>, TransportError> {
        self.0
            .lock()
            .unwrap()
            .get(&hash)
            .cloned()
            .ok_or(TransportError::NotFound)
    }

    fn put(&mut self, _: Hash, hash: Hash, bytes: &[u8]) -> Result<(), TransportError> {
        self.0.lock().unwrap().insert(hash, bytes.to_vec());
        Ok(())
    }
}

#[test]
#[ignore = "opt-in diagnostic for a 50 MiB shared-vault fixture"]
fn synthetic_exchange_ui_latency() {
    let directory = tempfile::tempdir().unwrap();
    let profiles = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let path = directory.path().join("fictional.lbx");
    let mut vault = profiles
        .create_shared(
            &path,
            &"fixture vault password".to_owned().into(),
            &"fixture recovery password".to_owned().into(),
            KdfParams {
                memory_kib: 8192,
                passes: 1,
                lanes: 1,
            },
            SharedProfile {
                username: "Fictional owner".into(),
                space_name: "Fictional space".into(),
                provider: ProviderConfiguration {
                    base_url: "https://gateway.storjshare.io".into(),
                    bucket: "fixture".into(),
                    access_key: "fixture-access".into(),
                    secret_key: "fixture-secret".into(),
                },
            },
        )
        .unwrap();
    let ids: Vec<_> = (0..18)
        .map(|index| {
            let mut entry = Entry::new();
            entry.title = format!("Fictional entry {index}");
            entry
                .add_attachment("fixture.bin".into(), vec![index; 768 * 1024])
                .unwrap();
            let id = entry.id.clone();
            vault.upsert_entry(entry).unwrap();
            id
        })
        .collect();

    let mut provider = Memory::default();
    vault.synchronize(&mut provider).unwrap();
    let baseline = Instant::now();
    vault.synchronize(&mut provider).unwrap();
    let baseline = baseline.elapsed();
    let mut workspace = Unlocked::new(vault);
    workspace.sync = SpaceSync::new(Some(Arc::new(provider)));
    let mut dom = mounted();
    update(&mut dom, |mut state| {
        state.set(Screen::Unlocked(Box::new(workspace)))
    });

    let start = Instant::now();
    let mut timings = Vec::new();
    loop {
        let turn = Instant::now();
        let synced = dom.in_scope(ScopeId::APP, || {
            let state = consume_context::<Session>();
            navigate(
                state,
                Destination::Entry(ids[timings.len() % ids.len()].clone()),
            );
            runtime::tick();
            matches!(&*state.peek(), Screen::Unlocked(u) if u.sync.status == Status::Synced)
        });
        dom.render_immediate_to_vec();
        timings.push(turn.elapsed());
        if synced {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "synthetic exchange stalled"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let total = start.elapsed();
    timings.sort_unstable();
    eprintln!(
        "file_mib={:.1} blocking_exchange_ms={:.0} background_exchange_ms={:.0} samples={} ui_turn_p95_ms={:.2} ui_turn_max_ms={:.2}",
        std::fs::metadata(path).unwrap().len() as f64 / 1048576.0,
        baseline.as_secs_f64() * 1000.0,
        total.as_secs_f64() * 1000.0,
        timings.len(),
        timings[(timings.len() * 95).div_ceil(100) - 1].as_secs_f64() * 1000.0,
        timings.last().unwrap().as_secs_f64() * 1000.0
    );
}
