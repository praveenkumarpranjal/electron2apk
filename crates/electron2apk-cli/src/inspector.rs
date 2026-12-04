use serde::Deserialize;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Event {
    Ipc {
        id: String,
        channel: String,
        direction: String,
        operation: String,
        #[serde(rename = "payloadBytes")]
        payload_bytes: u64,
        #[serde(rename = "roundTripUs")]
        round_trip_us: Option<u64>,
        #[serde(rename = "handlerUs")]
        handler_us: Option<u64>,
        ok: bool,
    },
    Memory {
        #[serde(rename = "appPssKb")]
        app_pss_kb: u64,
        #[serde(rename = "runtimeHeapBytes")]
        runtime_heap_bytes: Option<u64>,
        #[serde(default, rename = "boaHeapBytes")]
        boa_heap_bytes: Option<u64>,
    },
}

fn event(line: &str) -> Option<Event> {
    let line = if line.starts_with('{') {
        line
    } else {
        let (tag, record) = line.split_once("):")?;
        if !tag.split_once('/')?.1.split('(').next()?.trim().eq("E2aInspector") { return None; }
        record.trim()
    };
    if line.len() > 4096 { return None; }
    serde_json::from_str(line).ok()
}

fn percentile(values: impl Iterator<Item = u64>, percent: usize) -> Option<u64> {
    let mut values: Vec<_> = values.collect();
    values.sort_unstable();
    if values.is_empty() { return None; }
    values.get((values.len() * percent).div_ceil(100).saturating_sub(1)).copied()
}

fn sparkline(values: &VecDeque<u64>) -> String {
    let Some(max) = values.iter().max() else { return "unavailable".into(); };
    let min = values.iter().min().unwrap_or(max);
    let range = (max - min).max(1);
    let bars = ['▁','▂','▃','▄','▅','▆','▇','█'];
    values.iter().map(|value| bars[((value - min).saturating_mul(7) / range) as usize]).collect()
}

#[derive(Default)]
struct Summary {
    recent: VecDeque<(Instant, Event)>,
    pss: VecDeque<u64>,
    heap: Option<u64>,
    boa_heap: Option<u64>,
    started: Option<Instant>,
}

impl Summary {
    fn add(&mut self, observation: Event, now: Instant) {
        self.started.get_or_insert(now);
        if let Event::Memory { app_pss_kb, runtime_heap_bytes, boa_heap_bytes } = observation {
            self.pss.push_back(app_pss_kb);
            if self.pss.len() > 40 { self.pss.pop_front(); }
            self.heap = runtime_heap_bytes;
            if boa_heap_bytes.is_some() {
                self.boa_heap = boa_heap_bytes;
            }
        } else {
            self.recent.push_back((now, observation));
            if self.recent.len() > 4096 { self.recent.pop_front(); }
        }
        while self.recent.front().is_some_and(|(when, _)| now.duration_since(*when) > Duration::from_secs(10)) {
            self.recent.pop_front();
        }
    }

    fn render(&self, live: bool) {
        if live { print!("\x1b[2J\x1b[H"); }
        println!("electron2apk IPC inspector\n");
        for (label, handler) in [("Renderer round-trip", false), ("Main-process handler", true)] {
            let observations = || self.recent.iter().filter_map(|(_, event)| match event {
                Event::Ipc { handler_us, round_trip_us, .. } => if handler { *handler_us } else { *round_trip_us },
                _ => None,
            });
            let display = |sample: Option<u64>| sample.map_or_else(|| "unavailable".into(), |us| format!("{us} µs"));
            println!("{label:<23} p50 {}   p95 {}", display(percentile(observations(),50)),
                display(percentile(observations(),95)));
        }
        if live {
            let seconds = self.started.map_or(1.0, |start| start.elapsed().as_secs_f64().clamp(1.0,10.0));
            println!("IPC events per second   {:.1}", self.recent.len() as f64 / seconds);
        }
        println!("App PSS                {} {}", self.pss.back().map_or_else(|| "unavailable".into(), |n| format!("{n} KiB")), sparkline(&self.pss));
        println!("Rust allocator heap    {}", self.heap.map_or_else(|| "unavailable".into(), |n| format!("{n} bytes")));
        println!("Boa JS heap            {}", self.boa_heap.map_or_else(|| "unavailable".into(), |n| format!("{n} bytes (Boa call-scope attribution)")));
        println!("\n{:<18} {:<24} {:<15} {:<9} {:>8} {:>12} {:>12} Result", "ID", "Channel", "Direction", "Operation", "Bytes", "Renderer µs", "Handler µs");
        for (_, event) in self.recent.iter().rev().take(10) {
            if let Event::Ipc { id, channel, direction, operation, payload_bytes, round_trip_us, handler_us, ok } = event {
                let clean = |text: &str, n| text.chars().filter(|c| !c.is_control()).take(n).collect::<String>();
                let us = |value: Option<u64>| value.map_or_else(|| "—".into(), |time| time.to_string());
                println!("{:<18} {:<24} {:<15} {:<9} {:>8} {:>12} {:>12} {}", clean(id,18), clean(channel,24),
                    clean(direction,15), clean(operation,9), payload_bytes, us(*round_trip_us), us(*handler_us),
                    if *ok { "ok" } else { "error" });
            }
        }
        let _ = io::stdout().flush();
    }
}

fn consume(reader: impl BufRead, live: bool) -> Result<(), String> {
    let mut summary = Summary::default();
    let mut last_redraw = None;
    for line in reader.lines() {
        if let Some(record) = event(&line.map_err(|error| error.to_string())?) {
            let now = Instant::now();
            summary.add(record, now);
            if live && last_redraw.is_none_or(|last| now.duration_since(last) >= Duration::from_millis(150)) {
                summary.render(true);
                last_redraw = Some(now);
            }
        }
    }
    summary.render(false);
    Ok(())
}

pub fn run(device: Option<&str>, replay: Option<&Path>) -> Result<(), String> {
    if let Some(path) = replay {
        return consume(BufReader::new(File::open(path).map_err(|error| error.to_string())?), false);
    }
    let mut adb = Command::new(crate::toolchain::find_adb());
    if let Some(serial) = device { adb.args(["-s", serial]); }
    let mut child = adb.args(["logcat", "-v", "brief", "-T", "1", "-s", "E2aInspector:I"])
        .stdout(Stdio::piped()).spawn().map_err(|error| format!("Failed to run logcat: {error}"))?;
    println!("Waiting for telemetry from an APK built with --telemetry");
    let pipe = child.stdout.take().ok_or("ADB logcat pipe missing")?;
    let result = consume(BufReader::new(pipe), io::stdout().is_terminal());
    if result.is_err() { let _ = child.kill(); }
    let status = child.wait().map_err(|error| error.to_string())?;
    result?;
    if status.success() { Ok(()) } else { Err(format!("ADB logcat exited with {status}")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn pbt_inspector_rolling_summary(values in prop::collection::vec(0u64..1_000_000, 1..80)) {
            let mid = percentile(values.iter().copied(), 50).unwrap();
            let tail = percentile(values.iter().copied(), 95).unwrap();
            prop_assert!(mid <= tail);
            prop_assert!(values.contains(&mid) && values.contains(&tail));
        }

        #[test]
        fn pbt_inspector_bounded_event_recording(
            count in 1usize..120,
            oversized_pad in 4100usize..4300,
            boa_bytes in 1024u64..10_000_000,
        ) {
            let mut summary = Summary::default();
            let base = Instant::now();
            for i in 0..count {
                let line = format!(
                    r#"I/E2aInspector( 1234): {{"type":"ipc","id":"req-{i}","channel":"notes:list","direction":"rendererToMain","operation":"invoke","payloadBytes":32,"roundTripUs":400,"handlerUs":120,"ok":true}}"#
                );
                let parsed = event(&line).expect("valid inspector record");
                summary.add(parsed, base);
            }
            prop_assert!(summary.recent.len() <= 4096);
            prop_assert_eq!(summary.recent.len(), count);

            // Oversized records (> 4096 bytes) and non-E2aInspector tags must be rejected
            let huge = format!(r#"{{"type":"ipc","id":"{}","channel":"c","direction":"d","operation":"o","payloadBytes":1,"ok":true}}"#, "x".repeat(oversized_pad));
            prop_assert!(event(&huge).is_none());
            let other_line = r#"I/OtherTag( 1234): {"type":"memory","appPssKb":100}"#;
            prop_assert!(event(other_line).is_none());

            let mem_line = format!(
                r#"I/E2aInspector( 1234): {{"type":"memory","appPssKb":51200,"runtimeHeapBytes":204800,"boaHeapBytes":{boa_bytes}}}"#
            );
            summary.add(event(&mem_line).unwrap(), base);
            prop_assert_eq!(summary.boa_heap, Some(boa_bytes));
            prop_assert_eq!(summary.heap, Some(204800));
        }
    }
}
