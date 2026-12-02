use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const ASSET: &str = "e2a-ipc-policy.json";
const MAX_POLICY_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy)]
pub enum Direction {
    Invoke,
    Send,
    Receive,
}

#[derive(Default, Deserialize)]
pub struct IpcPolicy {
    invoke: BTreeSet<String>,
    send: BTreeSet<String>,
    receive: BTreeSet<String>,
}

impl IpcPolicy {
    pub fn allows(&self, direction: Direction, channel: &str) -> bool {
        match direction {
            Direction::Invoke => self.invoke.contains(channel),
            Direction::Send => self.send.contains(channel),
            Direction::Receive => self.receive.contains(channel),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Asset {
    schema: String,
    allow_list: IpcPolicy,
}

pub fn load(app_dir: &Path) -> Option<IpcPolicy> {
    let file = match File::open(app_dir.join(ASSET)) {
        Ok(file) => file,
        Err(err) if !cfg!(target_os = "android") && err.kind() == io::ErrorKind::NotFound => {
            // Isolated host conformance and repair can exercise IPC before APK packaging.
            return None;
        }
        Err(_) => return Some(IpcPolicy::default()),
    };
    let mut bytes = Vec::new();
    let result = file.take(MAX_POLICY_BYTES + 1).read_to_end(&mut bytes);
    if result.is_err() || bytes.len() as u64 > MAX_POLICY_BYTES {
        return Some(IpcPolicy::default());
    }
    let policy = serde_json::from_slice::<Asset>(&bytes)
        .ok()
        .filter(|asset| asset.schema == "e2a.ipc/v1")
        .map(|asset| asset.allow_list)
        .unwrap_or_default();
    Some(policy)
}
