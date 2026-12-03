use crate::templates;
use crate::toolchain::{ensure_debug_keystore, resolve_runtime_for_build, Toolchain};
use asar_core::{stage_input, AppManifest};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

#[derive(Debug)]
pub struct BuildOptions {
    pub input: PathBuf,
    pub output: PathBuf,
    pub package_id: Option<String>,
    pub app_name: Option<String>,
    pub runtime_so: Option<PathBuf>,
    pub mobile_adapt: bool,
    pub specialize: bool,
    pub install: bool,
    pub run: bool,
    pub device: Option<String>,
    /// Repair workspace whose approved, hash-verified adapters are packaged.
    pub adapters: Option<PathBuf>,
    pub ipc_allow: Option<PathBuf>,
    pub touch: crate::touch::Features,
    pub telemetry: bool,
    pub signing_keystore: Option<PathBuf>,
    pub parity_report: Option<PathBuf>,
}

#[derive(Debug)]
pub struct BuildReport {
    pub manifest: AppManifest,
    pub adapters: Vec<String>,
    pub parity: Option<String>,
    pub package_id: String,
    pub output_apk: PathBuf,
    pub apk_bytes: u64,
    pub runtime_so_bytes: u64,
    pub specialized_features: Option<Vec<String>>,
    pub elapsed_ms: u128,
}

fn sanitize_package_id(raw_name: &str) -> String {
    let slug: String = raw_name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let trimmed = slug.trim_matches('_');
    let clean = if trimmed.is_empty() {
        "electron_app"
    } else if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return format!("dev.electron2apk.app_{trimmed}");
    } else {
        trimmed
    };
    format!("dev.electron2apk.{clean}")
}

fn run_checked(mut cmd: std::process::Command, label: &str) -> Result<String, String> {
    let out = cmd
        .output()
        .map_err(|e| format!("Failed launching {label}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!("{label} failed:\n{stdout}\n{stderr}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn collect_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    if !dir.exists() {
        return Vec::new();
    }
    WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter(|e| {
            e.path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case(ext))
        })
        .map(|e| e.path().to_path_buf())
        .collect()
}

pub fn build_apk(tc: &Toolchain, opts: &BuildOptions) -> Result<BuildReport, String> {
    let started = Instant::now();
    let parity = opts.parity_report.as_deref().map(crate::parity::summary).transpose()?;
    let work = tempfile::Builder::new()
        .prefix("electron2apk-build-")
        .tempdir()
        .map_err(|e| format!("Failed creating build directory: {e}"))?;
    let work_dir = work.path();

    let assets_app_dir = work_dir.join("assets/app");
    let staged = stage_input(&opts.input, &assets_app_dir)
        .map_err(|e| format!("Failed staging Electron input: {e}"))?;

    let manifest = staged.manifest;
    for name in ["e2a-touch.json", "e2a-touch.js", "e2a-telemetry.json"] {
        if assets_app_dir.join(name).exists() {
            return Err(format!("The input contains the reserved file {name}"));
        }
    }
    if opts.touch.enabled() {
        let features = serde_json::to_vec(&opts.touch).map_err(|e| e.to_string())?;
        fs::write(assets_app_dir.join("e2a-touch.json"), features).map_err(|e| e.to_string())?;
        fs::write(assets_app_dir.join("e2a-touch.js"), crate::touch::SCRIPT).map_err(|e| e.to_string())?;
    }
    if opts.telemetry {
        fs::write(assets_app_dir.join("e2a-telemetry.json"), "true").map_err(|e| e.to_string())?;
    }
    let policy_path = assets_app_dir.join(e2a_scan::IPC_POLICY_ASSET);
    if policy_path.exists() {
        return Err(format!("The input contains the reserved file {}", e2a_scan::IPC_POLICY_ASSET));
    }
    let mut scan = e2a_scan::scan_app(&assets_app_dir, &manifest)
        .map_err(|e| format!("IPC contract scan failed: {e}"))?;
    if let Some(path) = &opts.ipc_allow {
        let reviewed = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        let reviewed = serde_json::from_slice(&reviewed)
            .map_err(|e| format!("Invalid IPC allow-list {}: {e}", path.display()))?;
        scan.ipc.allow_list.merge_reviewed(reviewed)?;
    }
    let policy = serde_json::to_vec(&serde_json::json!({
        "schema": scan.ipc.schema,
        "allowList": scan.ipc.allow_list,
    })).map_err(|e| e.to_string())?;
    if policy.len() > 4 * 1024 * 1024 {
        return Err("IPC policy is too large to load in the Android runtime".into());
    }
    fs::write(policy_path, policy).map_err(|e| format!("Failed writing IPC policy: {e}"))?;
    if scan.diagnostics.iter().any(|d| d.message.starts_with("Dynamic IPC channel")) {
        eprintln!("Some IPC channels are dynamic. Review autopsy and supply reviewed names with --ipc-allow if needed.");
    }

    let adapter_dir = assets_app_dir.join(electron2apk_rt::ADAPTERS_DIR_NAME);
    if adapter_dir.exists() {
        return Err("The input contains the reserved top-level e2a-adapters directory. Package generated adapters with --adapters.".into());
    }
    let adapters = match &opts.adapters {
        Some(ws) => crate::repair::stage_approved_adapters(ws, &adapter_dir)?,
        None => Vec::new(),
    };

    let (runtime_so, specialized_features) = resolve_runtime_for_build(
        opts.runtime_so.as_deref(),
        opts.specialize,
        &manifest.compatibility.active_capabilities,
        work_dir,
    )?;
    let runtime_so_bytes = fs::metadata(&runtime_so)
        .map_err(|e| format!("Failed reading {}: {e}", runtime_so.display()))?
        .len();

    let package_id = opts
        .package_id
        .clone()
        .unwrap_or_else(|| sanitize_package_id(&manifest.name));
    let app_name = opts
        .app_name
        .clone()
        .unwrap_or_else(|| manifest.window_title.clone());
    let version_name = if manifest.version.trim().is_empty() {
        "1.0.0".to_string()
    } else {
        manifest.version.clone()
    };

    let build_stamp = format!(
        "{}-{}-{}",
        version_name,
        manifest.payload_bytes,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    );

    // 1. Write AndroidManifest.xml
    let manifest_path = work_dir.join("AndroidManifest.xml");
    fs::write(
        &manifest_path,
        templates::android_manifest(&package_id, &app_name, &version_name, 1),
    )
    .map_err(|e| e.to_string())?;

    // 2. Write Android resources (styles + launcher icon)
    let res_dir = work_dir.join("res");
    fs::create_dir_all(res_dir.join("values")).map_err(|e| e.to_string())?;
    fs::create_dir_all(res_dir.join("mipmap-xxhdpi")).map_err(|e| e.to_string())?;
    fs::write(
        res_dir.join("values/styles.xml"),
        templates::styles_xml(&manifest.background_color),
    )
    .map_err(|e| e.to_string())?;

    let icon_dest = res_dir.join("mipmap-xxhdpi/ic_launcher.png");
    if let Some(ref rel_icon) = manifest.icon_candidate {
        let src_icon = assets_app_dir.join(rel_icon);
        if src_icon.is_file() {
            fs::copy(&src_icon, &icon_dest).map_err(|e| e.to_string())?;
        } else {
            fs::write(&icon_dest, templates::generate_default_icon_png())
                .map_err(|e| e.to_string())?;
        }
    } else {
        fs::write(&icon_dest, templates::generate_default_icon_png())
            .map_err(|e| e.to_string())?;
    }

    // 3. Write Java runtime bridge, NativeAdapters & MainActivity
    let caps_json = serde_json::to_string(&manifest.compatibility.active_capabilities)
        .unwrap_or_else(|_| "[]".into());
    let _ = fs::write(assets_app_dir.join(".e2a_capabilities.json"), &caps_json);

    let java_src_dir = work_dir.join("src/dev/electron2apk/runtime");
    fs::create_dir_all(&java_src_dir).map_err(|e| e.to_string())?;
    fs::write(
        java_src_dir.join("RustBridge.java"),
        templates::rust_bridge_java(),
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        java_src_dir.join("NativeAdapters.java"),
        templates::native_adapters_java(),
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        java_src_dir.join("MainActivity.java"),
        templates::main_activity_java(
            &app_name,
            &manifest.name,
            &version_name,
            &manifest.main_script,
            &manifest.entry_html,
            if scan.preloads.len() == 1 {
                scan.preloads.first().map(String::as_str)
            } else {
                manifest.preload_script.as_deref()
            },
            &manifest.background_color,
            &build_stamp,
            &caps_json,
            opts.mobile_adapt,
        ),
    )
    .map_err(|e| e.to_string())?;

    // 4. aapt2 compile
    let compiled_res = work_dir.join("compiled_res.zip");
    let mut c_compile = tc.command(&tc.aapt2);
    c_compile
        .arg("compile")
        .arg("--dir")
        .arg(&res_dir)
        .arg("-o")
        .arg(&compiled_res);
    run_checked(c_compile, "aapt2 compile")?;

    // 5. aapt2 link
    let base_apk = work_dir.join("base.apk");
    let gen_src = work_dir.join("gen_src");
    fs::create_dir_all(&gen_src).map_err(|e| e.to_string())?;
    let mut c_link = tc.command(&tc.aapt2);
    c_link
        .arg("link")
        .arg("-o")
        .arg(&base_apk)
        .arg("-I")
        .arg(&tc.android_jar)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--java")
        .arg(&gen_src)
        .arg("-A")
        .arg(work_dir.join("assets"))
        .arg(&compiled_res)
        .args([
            "--min-sdk-version",
            "26",
            "--target-sdk-version",
            "34",
            "--version-code",
            "1",
            "--version-name",
            &version_name,
        ]);
    run_checked(c_link, "aapt2 link")?;

    // 6. javac
    let classes_dir = work_dir.join("classes");
    fs::create_dir_all(&classes_dir).map_err(|e| e.to_string())?;
    let mut java_files = collect_files_with_ext(&work_dir.join("src"), "java");
    java_files.extend(collect_files_with_ext(&gen_src, "java"));

    let mut c_javac = tc.command(&tc.javac);
    c_javac
        .args(["-encoding", "UTF-8", "-source", "11", "-target", "11"])
        .arg("-classpath")
        .arg(&tc.android_jar)
        .arg("-d")
        .arg(&classes_dir);
    for jf in &java_files {
        c_javac.arg(jf);
    }
    run_checked(c_javac, "javac")?;

    // 7. d8
    let dex_out = work_dir.join("dex_out");
    fs::create_dir_all(&dex_out).map_err(|e| e.to_string())?;
    let class_files = collect_files_with_ext(&classes_dir, "class");
    let mut c_d8 = tc.command(&tc.d8);
    c_d8.args(["--min-api", "26"])
        .arg("--lib")
        .arg(&tc.android_jar)
        .arg("--output")
        .arg(&dex_out);
    for cf in &class_files {
        c_d8.arg(cf);
    }
    run_checked(c_d8, "d8")?;

    // 8. Repackage base.apk + classes.dex + lib/arm64-v8a/libelectron2apk_rt.so
    let unaligned_apk = work_dir.join("unaligned.apk");
    assemble_apk(
        &base_apk,
        &dex_out.join("classes.dex"),
        &runtime_so,
        &unaligned_apk,
    )?;

    // 9. zipalign -P 16 -f 4 (16KB page aligned native libraries for Android 15+)
    let aligned_apk = work_dir.join("aligned.apk");
    let mut c_align = tc.command(&tc.zipalign);
    c_align
        .args(["-P", "16", "-f", "4"])
        .arg(&unaligned_apk)
        .arg(&aligned_apk);
    run_checked(c_align, "zipalign")?;

    // 10. Sign and verify in the output directory before publishing the APK.
    let output_dir = opts
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(output_dir).map_err(|e| e.to_string())?;
    let output_stage = tempfile::tempdir_in(output_dir)
        .map_err(|e| format!("Failed staging signed APK in {}: {e}", output_dir.display()))?;
    let signed_apk = output_stage.path().join("signed.apk");
    let (keystore, store_pass, key_pass, alias) = if let Some(path) = &opts.signing_keystore {
        if !path.is_file() {
            return Err(format!("Keystore not found at {}", path.display()));
        }
        if std::env::var_os("ELECTRON2APK_KS_PASS").is_none() {
            return Err("Set ELECTRON2APK_KS_PASS to unlock the supplied keystore".into());
        }
        let key_pass = if std::env::var_os("ELECTRON2APK_KEY_PASS").is_some() {
            "env:ELECTRON2APK_KEY_PASS"
        } else {
            "env:ELECTRON2APK_KS_PASS"
        };
        (path.clone(), "env:ELECTRON2APK_KS_PASS", key_pass,
            std::env::var("ELECTRON2APK_KEY_ALIAS").ok())
    } else {
        (ensure_debug_keystore(tc)?, "pass:android", "pass:android", Some("androiddebugkey".into()))
    };
    let mut c_sign = tc.command(&tc.apksigner);
    c_sign
        .arg("sign")
        .arg("--ks")
        .arg(&keystore)
        .args(["--ks-pass", store_pass, "--key-pass", key_pass]);
    if let Some(alias) = alias {
        c_sign.arg("--ks-key-alias").arg(alias);
    }
    c_sign.arg("--out")
        .arg(&signed_apk)
        .arg(&aligned_apk);
    run_checked(c_sign, "apksigner sign")?;

    let mut c_verify = tc.command(&tc.apksigner);
    c_verify.arg("verify").arg(&signed_apk);
    run_checked(c_verify, "apksigner verify")?;

    let mut c_check_align = tc.command(&tc.zipalign);
    c_check_align.args(["-c", "-P", "16", "4"]).arg(&signed_apk);
    run_checked(c_check_align, "zipalign verify")?;

    let apk_bytes = fs::metadata(&signed_apk)
        .map_err(|e| e.to_string())?
        .len();
    fs::rename(&signed_apk, &opts.output)
        .map_err(|e| format!("Failed writing APK {}: {e}", opts.output.display()))?;

    if opts.install || opts.run {
        let adb = tc
            .adb
            .as_ref()
            .ok_or_else(|| "adb not found in Android SDK platform-tools".to_string())?;

        if opts.install {
            let mut c_inst = tc.command(adb);
            if let Some(ref dev) = opts.device {
                c_inst.args(["-s", dev]);
            }
            c_inst.args(["install", "-r"]).arg(&opts.output);
            run_checked(c_inst, "adb install")?;
        }

        if opts.run {
            let mut c_run = tc.command(adb);
            if let Some(ref dev) = opts.device {
                c_run.args(["-s", dev]);
            }
            c_run.args([
                "shell",
                "am",
                "start",
                "-n",
                &format!("{package_id}/dev.electron2apk.runtime.MainActivity"),
            ]);
            run_checked(c_run, "adb am start")?;
        }
    }

    Ok(BuildReport {
        manifest,
        adapters,
        parity,
        package_id,
        output_apk: opts.output.clone(),
        apk_bytes,
        runtime_so_bytes,
        specialized_features,
        elapsed_ms: started.elapsed().as_millis(),
    })
}

fn assemble_apk(
    base_apk: &Path,
    classes_dex: &Path,
    runtime_so: &Path,
    out_apk: &Path,
) -> Result<(), String> {
    let base_file = File::open(base_apk).map_err(|e| e.to_string())?;
    let mut archive = ZipArchive::new(base_file).map_err(|e| e.to_string())?;

    let out_file = File::create(out_apk).map_err(|e| e.to_string())?;
    let mut writer = ZipWriter::new(out_file);

    let mut buf = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        // Windows aapt2 can write backslashes within asset paths. Android indexes ZIP paths with '/'.
        let name = entry
            .name()
            .map_err(|e| e.to_string())?
            .replace('\\', "/");
        if entry.is_dir() {
            continue;
        }
        buf.clear();
        entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;

        let method = if name == "resources.arsc" || entry.compression() == CompressionMethod::Stored
        {
            CompressionMethod::Stored
        } else {
            CompressionMethod::Deflated
        };
        let opts = SimpleFileOptions::default().compression_method(method);
        writer.start_file(&name, opts).map_err(|e| e.to_string())?;
        writer.write_all(&buf).map_err(|e| e.to_string())?;
    }

    // Add classes.dex
    let dex_bytes = fs::read(classes_dex).map_err(|e| e.to_string())?;
    writer
        .start_file(
            "classes.dex",
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .map_err(|e| e.to_string())?;
    writer.write_all(&dex_bytes).map_err(|e| e.to_string())?;

    // Add lib/arm64-v8a/libelectron2apk_rt.so UNCOMPRESSED for zero-copy mmap + 16KB page alignment
    let so_bytes = fs::read(runtime_so).map_err(|e| e.to_string())?;
    writer
        .start_file(
            "lib/arm64-v8a/libelectron2apk_rt.so",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .map_err(|e| e.to_string())?;
    writer.write_all(&so_bytes).map_err(|e| e.to_string())?;

    writer.finish().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_windows_assets_at_android_zip_paths() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base.apk");
        let dex = temp.path().join("classes.dex");
        let runtime = temp.path().join("runtime.so");
        let output = temp.path().join("output.apk");
        let mut archive = ZipWriter::new(File::create(&base).unwrap());
        archive.start_file(r"assets/app\e2a-ipc-policy.json", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(b"ipc policy").unwrap();
        archive.finish().unwrap();
        fs::write(&dex, b"dex").unwrap();
        fs::write(&runtime, b"runtime").unwrap();

        assemble_apk(&base, &dex, &runtime, &output).unwrap();

        let mut archive = ZipArchive::new(File::open(output).unwrap()).unwrap();
        let mut policy = String::new();
        archive.by_name("assets/app/e2a-ipc-policy.json").unwrap()
            .read_to_string(&mut policy).unwrap();
        assert_eq!(policy, "ipc policy");
    }
}
