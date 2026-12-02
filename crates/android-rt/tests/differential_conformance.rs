use serde::Deserialize;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct ConformanceCase {
    category: String,
    name: String,
    ok: bool,
    value: serde_json::Value,
    error_code: Option<String>,
}

#[test]
fn differential_conformance_matches_host_nodejs() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let suite_path = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root missing")
        .join("conformance/suite.mjs");
    assert!(suite_path.is_file(), "conformance/suite.mjs missing");

    let node_bin = if Path::new("/opt/homebrew/bin/node").is_file() {
        "/opt/homebrew/bin/node"
    } else {
        "node"
    };

    let node_out = Command::new(node_bin)
        .arg(&suite_path)
        .output()
        .expect("failed running host node for differential conformance");
    assert!(
        node_out.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&node_out.stderr)
    );

    let node_cases: Vec<ConformanceCase> = serde_json::from_slice(&node_out.stdout)
        .expect("failed parsing node conformance JSON output");
    assert!(
        node_cases.len() >= 40,
        "expected >= 40 conformance test vectors, found {}",
        node_cases.len()
    );

    let tmp = tempdir().unwrap();
    let rt_json = electron2apk_rt::run_conformance_script(&suite_path, tmp.path())
        .expect("android-rt failed executing conformance/suite.mjs");
    let rt_cases: Vec<ConformanceCase> = serde_json::from_str(&rt_json)
        .expect("failed parsing android-rt conformance JSON output");

    assert_eq!(
        node_cases.len(),
        rt_cases.len(),
        "case count mismatch: node={} android-rt={}",
        node_cases.len(),
        rt_cases.len()
    );

    let mut mismatches = Vec::new();
    for (n, r) in node_cases.iter().zip(rt_cases.iter()) {
        if n != r {
            mismatches.push(format!(
                "[{}:{}] Node={:?} vs electron2apk={:?}",
                n.category, n.name, n, r
            ));
        }
    }

    assert!(
        mismatches.is_empty(),
        "Differential conformance mismatches ({}/{}):\n{}",
        mismatches.len(),
        node_cases.len(),
        mismatches.join("\n")
    );
}
