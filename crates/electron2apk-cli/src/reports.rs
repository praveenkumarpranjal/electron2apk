use crate::templates::xml_escape;
use clap::ValueEnum;
use e2a_scan::ScanReport;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io;
use std::path::Path;
use walkdir::WalkDir;
use zip::ZipArchive;

#[derive(Clone, Copy, ValueEnum)]
pub enum ReportFormat {
    Text,
    Json,
    Html,
}

pub fn autopsy(input: &Path, format: ReportFormat, output: Option<&Path>) -> Result<(), String> {
    let (kind, resolved, bundle_bytes) =
        asar_core::resolve_input(input).map_err(|e| e.to_string())?;
    let report = if resolved.is_dir() {
        let manifest = asar_core::analyze_dir(&resolved, kind, bundle_bytes, 0, 0)
            .map_err(|e| e.to_string())?;
        e2a_scan::scan_app(&resolved, &manifest)
    } else {
        let stage = tempfile::tempdir().map_err(|e| e.to_string())?;
        let app =
            asar_core::stage_input(input, &stage.path().join("app")).map_err(|e| e.to_string())?;
        e2a_scan::scan_app(&app.app_dir, &app.manifest)
    }
    .map_err(|e| e.to_string())?;
    let content = match format {
        ReportFormat::Text => autopsy_text(&report),
        ReportFormat::Json => serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
        ReportFormat::Html => autopsy_html(&report)?,
    };
    if let Some(path) = output {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, content + "\n").map_err(|e| format!("{}: {e}", path.display()))?;
    } else {
        println!("{content}");
    }
    Ok(())
}

fn autopsy_text(report: &ScanReport) -> String {
    let mut output = format!(
        "{}\nCoverage: {}% ({}/{})\nStartup viability: {}\nMain: {}\nPreloads: {}\n",
        report.name,
        report.coverage_percent,
        report.covered,
        report.dependency_count,
        report.startup_viability,
        report.main,
        report
            .preloads
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", "),
    );
    output.push_str("\nClassification  API or dependency\n");
    for item in &report.findings {
        let _ = writeln!(
            output,
            "{:<15} {:?} {} — {}",
            item.classification.as_str(),
            item.kind,
            item.name,
            item.detail,
        );
        for marker in &item.markers {
            let _ = writeln!(output, "  {marker}");
        }
    }
    output.push_str("\nIPC graph\n");
    for site in &report.ipc.sites {
        let _ = writeln!(
            output,
            "{} {:?} {} ({}:{})",
            site.direction,
            site.operation,
            site.channel.as_deref().unwrap_or("(dynamic)"),
            site.location.file,
            site.location.byte_offset,
        );
    }
    for diagnostic in &report.diagnostics {
        let _ = writeln!(
            output,
            "{}:{} — {}",
            diagnostic.location.file, diagnostic.location.byte_offset, diagnostic.message,
        );
    }
    output.trim_end().to_owned()
}

fn autopsy_html(report: &ScanReport) -> Result<String, String> {
    let mut output = format!(
        r#"<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{name} · Electron2APK autopsy</title>
<style>
:root {{ color-scheme: light dark; font-family: system-ui, sans-serif }}
main {{ margin: 2rem auto; padding: 0 1rem; max-width: 70rem }}
table {{ width: 100%; border-collapse: collapse }}
td, th {{ border-bottom: 1px solid #8886; padding: .7rem; text-align: left }}
td, pre {{ overflow-wrap: anywhere }}
pre {{ white-space: pre-wrap }}
</style>
<main><h1>{name}</h1><p>Coverage <strong>{}% ({}/{})</strong> · Startup <strong>{}</strong></p>
<h2>API and dependency inventory</h2>
<table><thead><tr><th>Kind</th><th>API or dependency</th><th>Classification</th><th>Detail</th></tr></thead><tbody>
"#,
        report.coverage_percent,
        report.covered,
        report.dependency_count,
        report.startup_viability,
        name = xml_escape(&report.name),
    );
    for item in &report.findings {
        let _ = write!(
            output,
            "<tr><td>{:?}</td><td>{}</td><td>{}</td><td>{}",
            item.kind,
            xml_escape(&item.name),
            item.classification.as_str(),
            xml_escape(item.detail),
        );
        for marker in &item.markers {
            let _ = write!(output, "<br><code>{}</code>", xml_escape(marker));
        }
        output.push_str("</td></tr>\n");
    }
    output.push_str("</tbody></table><h2>IPC contract</h2><pre>");
    let contract = serde_json::to_string_pretty(&report.ipc).map_err(|e| e.to_string())?;
    output.push_str(&xml_escape(&contract));
    output.push_str("</pre>");
    if !report.diagnostics.is_empty() {
        output.push_str("<h2>Scan diagnostics</h2><ul>");
        for diagnostic in &report.diagnostics {
            let _ = write!(
                output,
                "<li>{}:{} — {}</li>",
                xml_escape(&diagnostic.location.file),
                diagnostic.location.byte_offset,
                xml_escape(diagnostic.message),
            );
        }
        output.push_str("</ul>");
    }
    output.push_str("</main></html>");
    Ok(output)
}

fn size_on_disk(path: &Path) -> io::Result<u64> {
    if path.is_file() {
        return Ok(fs::metadata(path)?.len());
    }
    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .try_fold(0, |total, entry| {
            let entry = entry.map_err(io::Error::other)?;
            if entry.file_type().is_file() {
                Ok(total + entry.metadata().map_err(io::Error::other)?.len())
            } else {
                Ok(total)
            }
        })
}

fn measure_bloat(input: &Path, apk: &Path) -> Result<BloatSizes, String> {
    let work = tempfile::tempdir().map_err(|e| e.to_string())?;
    let app = asar_core::stage_input(input, &work.path().join("app")).map_err(|e| e.to_string())?;
    let archive = File::open(apk).map_err(|e| format!("{}: {e}", apk.display()))?;
    let apk_bytes = archive.metadata().map_err(|e| e.to_string())?.len();
    let mut archive = ZipArchive::new(archive).map_err(|e| format!("Invalid APK: {e}"))?;
    let runtime = archive
        .by_name("lib/arm64-v8a/libelectron2apk_rt.so")
        .map_err(|e| format!("APK is missing the arm64 electron2apk runtime: {e}"))?;
    Ok(BloatSizes {
        input: size_on_disk(input).map_err(|e| e.to_string())?,
        extracted: size_on_disk(&app.app_dir).map_err(|e| e.to_string())?,
        apk: apk_bytes,
        runtime: runtime.size(),
    })
}

pub fn bloat(input: &Path, apk: &Path) -> Result<(), String> {
    let sizes = measure_bloat(input, apk)?;
    println!("Input: {} bytes", sizes.input);
    println!("Extracted app: {} bytes", sizes.extracted);
    println!("APK: {} bytes", sizes.apk);
    println!("Runtime .so: {} bytes", sizes.runtime);
    match sizes.reduction() {
        Some(percent) => println!("Input to APK reduction: {percent:.2}%"),
        None => println!("Input to APK reduction: unavailable for empty input"),
    }
    Ok(())
}

struct BloatSizes {
    input: u64,
    extracted: u64,
    apk: u64,
    runtime: u64,
}

impl BloatSizes {
    fn reduction(&self) -> Option<f64> {
        (self.input != 0).then(|| (1.0 - self.apk as f64 / self.input as f64) * 100.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20))]

        #[test]
        fn pbt_bloat_from_artifact_bytes(
            main_bytes in prop::collection::vec(any::<u8>(), 1..512),
            rt_bytes in prop::collection::vec(any::<u8>(), 16..1024),
        ) {
            let tmp = tempfile::tempdir().unwrap();
            let app_dir = tmp.path().join("app");
            fs::create_dir_all(&app_dir).unwrap();
            let pkg = br#"{"name":"bloat-test","main":"main.js"}"#;
            fs::write(app_dir.join("package.json"), pkg).unwrap();
            fs::write(app_dir.join("main.js"), &main_bytes).unwrap();

            let apk_path = tmp.path().join("out.apk");
            {
                let f = File::create(&apk_path).unwrap();
                let mut zw = ZipWriter::new(f);
                zw.start_file("lib/arm64-v8a/libelectron2apk_rt.so", SimpleFileOptions::default()).unwrap();
                zw.write_all(&rt_bytes).unwrap();
                zw.finish().unwrap();
            }

            let expected_input = (pkg.len() + main_bytes.len()) as u64;
            let expected_apk = fs::metadata(&apk_path).unwrap().len();
            let sizes = measure_bloat(&app_dir, &apk_path).unwrap();
            prop_assert_eq!(sizes.input, expected_input);
            prop_assert_eq!(sizes.extracted, expected_input);
            prop_assert_eq!(sizes.apk, expected_apk);
            prop_assert_eq!(sizes.runtime, rt_bytes.len() as u64);
            let expected_red = (1.0 - expected_apk as f64 / expected_input as f64) * 100.0;
            prop_assert!((sizes.reduction().unwrap() - expected_red).abs() < 1e-9);

            let zero = BloatSizes { input: 0, extracted: 0, apk: expected_apk, runtime: rt_bytes.len() as u64 };
            prop_assert!(zero.reduction().is_none());
        }
    }
}
