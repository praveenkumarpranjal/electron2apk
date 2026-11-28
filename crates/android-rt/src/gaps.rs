//! Compatibility-gap capture model shared by the on-device runtime, the host replay session,
//! and the `electron2apk repair` engine.
//!
//! A gap is any access to a module/API the runtime cannot provide. Besides the `module.symbol`
//! counter recorded since v0.4, each gap now carries the evidence the repair engine needs to
//! synthesize and test an adapter: the access kinds observed, the structured access path
//! (including the arguments of intermediate calls), sanitized argument samples, the Boa call
//! stack at first sight, the directory that required the module, and the observed runtime
//! behavior (what the no-op stub did instead of the real API).

use serde::{Deserialize, Serialize};

/// Maximum distinct argument samples retained per gap.
pub const GAP_SAMPLE_LIMIT: usize = 5;
/// Maximum JS frames retained per gap stack.
pub const GAP_STACK_LIMIT: usize = 16;
/// Schema tag written into `__e2a_compat_gaps.json`.
pub const GAP_REPORT_SCHEMA: &str = "e2a.compat-gaps/v2";
/// Logcat marker for structured gap traces (one JSON object per line).
pub const GAP_TRACE_MARKER: &str = "[CompatGapTrace] ";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CompatGap {
    pub module: String,
    pub symbol: String,
    pub count: u64,
    /// Access kinds observed: `import`, `get`, `call`, `construct`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    /// Structured access path: `[{"t":"get","k":"x"},{"t":"call","args":[..]},{"t":"new","args":[..]}]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<serde_json::Value>,
    /// Distinct sanitized argument lists seen for `call` / `construct` accesses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<serde_json::Value>,
    /// JS function names (innermost first) at first observation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack: Vec<String>,
    /// Directory of the module that issued the `require`/`import`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_from: Option<String>,
    /// What the runtime actually did instead of the desktop behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
}

/// One observation emitted by the JS recording stub.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GapEvent {
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

/// One structured trace line as emitted to logcat on device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GapTrace {
    pub module: String,
    pub symbol: String,
    #[serde(default)]
    pub event: GapEvent,
    #[serde(default)]
    pub stack: Vec<String>,
}

fn observed_for(kind: &str) -> &'static str {
    match kind {
        "import" => "module resolved to a recording no-op stub instead of the desktop implementation",
        "get" => "property read returned a recording stub (truthy callable proxy) instead of a real value",
        "call" => "call performed no work and returned a recording stub instead of a real result",
        "construct" => "constructor returned a recording stub instead of a real instance",
        _ => "access was intercepted by a recording stub",
    }
}

/// Merge one observation into `gaps`. Returns `true` when new evidence was added
/// (new gap, new access kind, or new distinct argument sample), i.e. when the persisted
/// report and trace stream should be refreshed.
pub fn merge_gap_event(
    gaps: &mut Vec<CompatGap>,
    module: &str,
    symbol: &str,
    event: &GapEvent,
    stack: &[String],
) -> bool {
    let kind = if event.kind.is_empty() {
        "get".to_string()
    } else {
        event.kind.clone()
    };

    let idx = match gaps
        .iter()
        .position(|g| g.module == module && g.symbol == symbol)
    {
        Some(i) => i,
        None => {
            gaps.push(CompatGap {
                module: module.to_string(),
                symbol: symbol.to_string(),
                count: 0,
                kinds: Vec::new(),
                path: event.path.clone(),
                samples: Vec::new(),
                stack: stack.iter().take(GAP_STACK_LIMIT).cloned().collect(),
                required_from: event.from.clone(),
                observed: Some(observed_for(&kind).to_string()),
            });
            gaps.len() - 1
        }
    };

    let gap = &mut gaps[idx];
    let mut changed = gap.count == 0;
    gap.count += 1;

    if !gap.kinds.iter().any(|k| k == &kind) {
        gap.kinds.push(kind.clone());
        gap.observed = Some(observed_for(&kind).to_string());
        changed = true;
    }
    if gap.path.is_none() && event.path.is_some() {
        gap.path = event.path.clone();
        changed = true;
    }
    if gap.stack.is_empty() && !stack.is_empty() {
        gap.stack = stack.iter().take(GAP_STACK_LIMIT).cloned().collect();
        changed = true;
    }
    if gap.required_from.is_none() && event.from.is_some() {
        gap.required_from = event.from.clone();
        changed = true;
    }
    if matches!(kind.as_str(), "call" | "construct") {
        let args = event
            .args
            .clone()
            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
        if gap.samples.len() < GAP_SAMPLE_LIMIT && !gap.samples.contains(&args) {
            gap.samples.push(args);
            changed = true;
        }
    }
    changed
}

/// Merge a whole gap (e.g. from a device report) into `gaps`, combining counts and evidence.
pub fn merge_gap(gaps: &mut Vec<CompatGap>, incoming: &CompatGap) {
    match gaps
        .iter_mut()
        .find(|g| g.module == incoming.module && g.symbol == incoming.symbol)
    {
        Some(g) => {
            g.count += incoming.count;
            for k in &incoming.kinds {
                if !g.kinds.contains(k) {
                    g.kinds.push(k.clone());
                }
            }
            for s in &incoming.samples {
                if g.samples.len() < GAP_SAMPLE_LIMIT && !g.samples.contains(s) {
                    g.samples.push(s.clone());
                }
            }
            if g.path.is_none() {
                g.path = incoming.path.clone();
            }
            if g.stack.is_empty() {
                g.stack = incoming.stack.clone();
            }
            if g.required_from.is_none() {
                g.required_from = incoming.required_from.clone();
            }
            if g.observed.is_none() {
                g.observed = incoming.observed.clone();
            }
        }
        None => gaps.push(incoming.clone()),
    }
}

/// Build the persisted `__e2a_compat_gaps.json` payload.
pub fn gap_report_json(gaps: &[CompatGap]) -> serde_json::Value {
    serde_json::json!({
        "schema": GAP_REPORT_SCHEMA,
        "recordedGaps": gaps,
        "conformanceStub": gaps
            .iter()
            .map(|g| format!("// TODO shim {}.{}", g.module, g.symbol))
            .collect::<Vec<_>>(),
    })
}

/// Parse either a v1/v2 gap report object (`{"recordedGaps": [...]}`) or a bare gap array.
pub fn parse_gap_report(text: &str) -> Result<Vec<CompatGap>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("Invalid gap report JSON: {e}"))?;
    let arr = if v.is_array() {
        v
    } else {
        v.get("recordedGaps")
            .cloned()
            .ok_or_else(|| "Gap report is missing 'recordedGaps'".to_string())?
    };
    serde_json::from_value(arr).map_err(|e| format!("Invalid gap entries: {e}"))
}

/// Extract structured `[CompatGapTrace]` events from logcat text and fold them into gaps.
/// Each trace line represents an observation that added evidence on device, so counts
/// reconstructed from logcat are lower bounds.
pub fn gaps_from_logcat(text: &str) -> Vec<CompatGap> {
    let mut gaps = Vec::new();
    for line in text.lines() {
        let Some(pos) = line.find(GAP_TRACE_MARKER) else {
            continue;
        };
        let json = &line[pos + GAP_TRACE_MARKER.len()..];
        if let Ok(trace) = serde_json::from_str::<GapTrace>(json.trim()) {
            merge_gap_event(
                &mut gaps,
                &trace.module,
                &trace.symbol,
                &trace.event,
                &trace.stack,
            );
        }
    }
    gaps
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn merge_tracks_kinds_samples_and_dedupes() {
        let mut gaps = Vec::new();
        let ev = GapEvent {
            kind: "call".into(),
            path: Some(json!([{"t": "get", "k": "foo"}, {"t": "call"}])),
            args: Some(json!([1, "a"])),
            from: Some("/app".into()),
        };
        assert!(merge_gap_event(&mut gaps, "m", "foo()", &ev, &["main".into()]));
        // Same sample again: counted but no new evidence.
        assert!(!merge_gap_event(&mut gaps, "m", "foo()", &ev, &[]));
        let ev2 = GapEvent {
            args: Some(json!([2])),
            ..ev.clone()
        };
        assert!(merge_gap_event(&mut gaps, "m", "foo()", &ev2, &[]));
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].count, 3);
        assert_eq!(gaps[0].samples.len(), 2);
        assert_eq!(gaps[0].stack, vec!["main".to_string()]);
        assert_eq!(gaps[0].required_from.as_deref(), Some("/app"));
    }

    #[test]
    fn samples_are_capped() {
        let mut gaps = Vec::new();
        for i in 0..(GAP_SAMPLE_LIMIT + 3) {
            let ev = GapEvent {
                kind: "call".into(),
                args: Some(json!([i])),
                ..Default::default()
            };
            merge_gap_event(&mut gaps, "m", "f()", &ev, &[]);
        }
        assert_eq!(gaps[0].samples.len(), GAP_SAMPLE_LIMIT);
    }

    #[test]
    fn parses_v1_reports_and_logcat_traces() {
        let v1 = r#"{"recordedGaps":[{"module":"x","symbol":"<import>","count":2}],"conformanceStub":[]}"#;
        let gaps = parse_gap_report(v1).unwrap();
        assert_eq!(gaps[0].module, "x");
        assert!(gaps[0].kinds.is_empty());

        let logcat = format!(
            "11-28 10:00:00.000  123  456 W Electron2ApkRt: {GAP_TRACE_MARKER}{}\nunrelated line\n",
            serde_json::to_string(&GapTrace {
                module: "keychain".into(),
                symbol: "get()".into(),
                event: GapEvent {
                    kind: "call".into(),
                    args: Some(json!(["svc"])),
                    ..Default::default()
                },
                stack: vec!["loadSecrets".into()],
            })
            .unwrap()
        );
        let gaps = gaps_from_logcat(&logcat);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].samples, vec![json!(["svc"])]);
        assert_eq!(gaps[0].stack, vec!["loadSecrets".to_string()]);
    }
}
