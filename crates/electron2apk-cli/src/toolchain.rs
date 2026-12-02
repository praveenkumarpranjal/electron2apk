use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ALL_DEFAULT_FEATURES: &[&str] = &["keytar", "pty", "sqlite", "zlib"];

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Toolchain {
    pub java_home: PathBuf,
    pub java: PathBuf,
    pub javac: PathBuf,
    pub keytool: PathBuf,
    pub sdk_root: PathBuf,
    pub android_jar: PathBuf,
    pub build_tools_dir: PathBuf,
    pub aapt2: PathBuf,
    pub d8: PathBuf,
    pub zipalign: PathBuf,
    pub apksigner: PathBuf,
    pub adb: Option<PathBuf>,
    pub ndk_clang: Option<PathBuf>,
}

fn is_workspace_root(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file() && dir.join("crates/android-rt/Cargo.toml").is_file()
}

pub fn find_workspace_root() -> Option<PathBuf> {
    if let Ok(cwd) = env::current_dir() {
        for anc in cwd.ancestors() {
            if is_workspace_root(anc) {
                return Some(anc.to_path_buf());
            }
        }
    }
    if let Ok(exe) = env::current_exe() {
        for anc in exe.ancestors() {
            if is_workspace_root(anc) {
                return Some(anc.to_path_buf());
            }
        }
    }
    None
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Inspects an `electron2apk_rt` shared library's dynamic symbol strings to identify which
/// optional Cargo features were compiled in (`None` if unmarked/custom binary).
pub fn inspect_runtime_so_features(so_path: &Path) -> Result<Option<BTreeSet<String>>, String> {
    let bytes =
        fs::read(so_path).map_err(|e| format!("Failed reading {}: {e}", so_path.display()))?;
    if !contains_bytes(&bytes, b"__e2a_rt_marker_v1\0") {
        return Ok(None);
    }
    let mut feats = BTreeSet::new();
    for feat in ALL_DEFAULT_FEATURES {
        let sym = format!("__e2a_cap_{feat}\0");
        if contains_bytes(&bytes, sym.as_bytes()) {
            feats.insert((*feat).to_string());
        }
    }
    Ok(Some(feats))
}

fn executable(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}{}", env::consts::EXE_SUFFIX))
}

fn valid_java_home(dir: &Path) -> bool {
    let bin = dir.join("bin");
    ["java", "javac", "keytool"]
        .iter()
        .all(|name| executable(&bin, name).is_file())
}

pub fn resolve_java_home() -> Result<PathBuf, String> {
    if let Ok(jh) = env::var("JAVA_HOME") {
        let p = PathBuf::from(jh);
        if valid_java_home(&p) {
            return Ok(p);
        }
    }

    if let Some(path) = env::var_os("PATH") {
        for bin in env::split_paths(&path) {
            if let Some(dir) = bin.parent().filter(|dir| valid_java_home(dir)) {
                return Ok(dir.to_path_buf());
            }
        }
    }

    if let Ok(out) = Command::new("/usr/libexec/java_home").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let p = PathBuf::from(s);
            if valid_java_home(&p) {
                return Ok(p);
            }
        }
    }

    for candidate in [
        "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
        "/usr/local/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
    ] {
        let p = PathBuf::from(candidate);
        if valid_java_home(&p) {
            return Ok(p);
        }
    }

    Err(
        "Could not locate a JDK. Install JDK 17 or later and set JAVA_HOME to its installation directory."
            .into(),
    )
}

fn find_sdk_root() -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(v) = env::var(var) {
            candidates.push(PathBuf::from(v));
        }
    }
    candidates.push(PathBuf::from("/opt/homebrew/share/android-commandlinetools"));
    if let Some(home) = env::home_dir() {
        candidates.push(home.join("Library/Android/sdk"));
    }
    if let Some(local_app_data) = env::var_os("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local_app_data).join("Android/sdk"));
    }

    for c in candidates {
        if c.join("platforms").is_dir() && c.join("build-tools").is_dir() {
            return Ok(c);
        }
    }
    Err(
        "Could not locate Android SDK root with platforms/ and build-tools/. Install `android-commandlinetools` (`sdkmanager \"platforms;android-34\" \"build-tools;35.0.0\" \"platform-tools\"`) or set ANDROID_HOME."
            .into(),
    )
}

/// Locate `adb` without requiring the full build toolchain (used by `repair pull`).
pub fn find_adb() -> PathBuf {
    if let Ok(root) = find_sdk_root() {
        let p = executable(&root.join("platform-tools"), "adb");
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("adb")
}

fn pick_highest_subdir(parent: &Path) -> Option<PathBuf> {
    let mut dirs: Vec<(String, PathBuf)> = fs::read_dir(parent)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    dirs.into_iter().map(|(_, p)| p).next()
}

fn find_ndk_clang(sdk_root: &Path) -> Option<PathBuf> {
    let ndk_root = sdk_root.join("ndk");
    let mut search_roots = Vec::new();
    for var in ["ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"] {
        if let Ok(v) = env::var(var) {
            let p = PathBuf::from(v);
            if p.is_dir() {
                search_roots.push(p);
            }
        }
    }
    if ndk_root.is_dir() {
        search_roots.push(ndk_root);
    }
    if let Ok(home) = env::var("HOME") {
        let alt = PathBuf::from(home).join("Library/Android/sdk/ndk");
        if alt.is_dir() {
            search_roots.push(alt);
        }
    }

    for root in search_roots {
        let prebuilt_direct = root.join("toolchains/llvm/prebuilt");
        let check_dir = if prebuilt_direct.is_dir() {
            Some(root)
        } else {
            pick_highest_subdir(&root)
        };
        if let Some(ver_dir) = check_dir {
            let prebuilt = ver_dir.join("toolchains/llvm/prebuilt");
            if let Ok(entries) = fs::read_dir(&prebuilt) {
                for e in entries.filter_map(Result::ok) {
                    let bin_dir = e.path().join("bin");
                    if cfg!(windows) {
                        let clang = executable(&bin_dir, "clang");
                        if e.file_name() == "windows-x86_64" && clang.is_file() {
                            return Some(clang);
                        }
                        continue;
                    }
                    for api in [28, 29, 30, 31, 33, 34, 35, 26] {
                        let clang = bin_dir.join(format!("aarch64-linux-android{api}-clang"));
                        if clang.is_file() {
                            return Some(clang);
                        }
                    }
                }
            }
        }
    }
    None
}

impl Toolchain {
    pub fn discover() -> Result<Self, String> {
        let java_home = resolve_java_home()?;
        let java_bin = java_home.join("bin");
        let java = executable(&java_bin, "java");
        let javac = executable(&java_bin, "javac");
        let keytool = executable(&java_bin, "keytool");

        let sdk_root = find_sdk_root()?;

        let platform_dir = sdk_root.join("platforms/android-34");
        let android_jar = if platform_dir.join("android.jar").is_file() {
            platform_dir.join("android.jar")
        } else {
            pick_highest_subdir(&sdk_root.join("platforms"))
                .map(|p| p.join("android.jar"))
                .filter(|p| p.is_file())
                .ok_or_else(|| {
                    format!(
                        "No android.jar found under {}. Run: sdkmanager \"platforms;android-34\"",
                        sdk_root.join("platforms").display()
                    )
                })?
        };

        let build_tools_dir = pick_highest_subdir(&sdk_root.join("build-tools")).ok_or_else(|| {
            format!(
                "No Android build-tools found under {}. Run: sdkmanager \"build-tools;35.0.0\"",
                sdk_root.join("build-tools").display()
            )
        })?;

        let major = build_tools_dir
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.split('.').next())
            .and_then(|major| major.parse::<u32>().ok());
        if major.is_none_or(|major| major < 35) {
            return Err("16 KiB APK alignment requires Android build-tools 35.0.0 or later. Run: sdkmanager \"build-tools;35.0.0\"".into());
        }

        let aapt2 = executable(&build_tools_dir, "aapt2");
        let zipalign = executable(&build_tools_dir, "zipalign");
        let (d8, apksigner) = if cfg!(windows) {
            (
                build_tools_dir.join("lib/d8.jar"),
                build_tools_dir.join("lib/apksigner.jar"),
            )
        } else {
            (build_tools_dir.join("d8"), build_tools_dir.join("apksigner"))
        };

        for (name, path) in [
            ("aapt2", &aapt2),
            ("d8", &d8),
            ("zipalign", &zipalign),
            ("apksigner", &apksigner),
        ] {
            if !path.is_file() {
                return Err(format!(
                    "Missing Android build tool {name} at {}. Reinstall build-tools via sdkmanager.",
                    path.display()
                ));
            }
        }

        let adb_candidate = executable(&sdk_root.join("platform-tools"), "adb");
        let adb = if adb_candidate.is_file() {
            Some(adb_candidate)
        } else {
            None
        };

        let ndk_clang = find_ndk_clang(&sdk_root).or_else(|| {
            let mut micro_candidates = vec![PathBuf::from(".android-sysroot/lib64/libc.so")];
            if let Some(ws) = find_workspace_root() {
                micro_candidates.push(ws.join(".android-sysroot/lib64/libc.so"));
            }
            micro_candidates.into_iter().find(|p| p.is_file())
        });

        Ok(Self {
            java_home,
            java,
            javac,
            keytool,
            sdk_root,
            android_jar,
            build_tools_dir,
            aapt2,
            d8,
            zipalign,
            apksigner,
            adb,
            ndk_clang,
        })
    }

    pub fn command(&self, program: &Path) -> Command {
        let mut cmd = if cfg!(windows) && program == self.d8 {
            let mut cmd = Command::new(&self.java);
            cmd.arg("-cp").arg(program).arg("com.android.tools.r8.D8");
            cmd
        } else if cfg!(windows) && program == self.apksigner {
            let mut cmd = Command::new(&self.java);
            cmd.arg("-jar").arg(program);
            cmd
        } else {
            Command::new(program)
        };
        cmd.env("JAVA_HOME", &self.java_home);
        cmd
    }
}

pub fn select_explicit_runtime_so(
    explicit: Option<&Path>,
    env_override: Option<&str>,
) -> Result<Option<PathBuf>, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(Some(p.to_path_buf()));
        }
        return Err(format!("Specified --runtime-so not found: {}", p.display()));
    }

    if let Some(raw) = env_override {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Ok(Some(p));
            }
            return Err(format!(
                "ELECTRON2APK_RT_SO points to missing file: {}",
                p.display()
            ));
        }
    }

    Ok(None)
}

pub fn cargo_target_directory(ws_root: &Path) -> PathBuf {
    if let Ok(out) = Command::new("cargo")
        .current_dir(ws_root)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()
    {
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(dir) = v.get("target_directory").and_then(|d| d.as_str()) {
                    if !dir.trim().is_empty() {
                        return PathBuf::from(dir);
                    }
                }
            }
        }
    }
    if let Some(raw) = env::var_os("CARGO_TARGET_DIR") {
        let p = PathBuf::from(raw);
        if !p.as_os_str().is_empty() {
            return if p.is_absolute() { p } else { ws_root.join(p) };
        }
    }
    ws_root.join("target")
}

pub fn find_runtime_so(explicit: Option<&Path>) -> Result<PathBuf, String> {
    let env_val = env::var("ELECTRON2APK_RT_SO").ok();
    if let Some(p) = select_explicit_runtime_so(explicit, env_val.as_deref())? {
        return Ok(p);
    }

    let mut candidates = Vec::new();
    if let Some(ws) = find_workspace_root() {
        let cfg_target = cargo_target_directory(&ws);
        candidates.push(cfg_target.join("aarch64-linux-android/release/libelectron2apk_rt.so"));
        candidates.push(cfg_target.join("aarch64-linux-android/debug/libelectron2apk_rt.so"));
        candidates.push(ws.join("target/aarch64-linux-android/release/libelectron2apk_rt.so"));
        candidates.push(ws.join("target/aarch64-linux-android/debug/libelectron2apk_rt.so"));
    }
    candidates.push(PathBuf::from(
        "target/aarch64-linux-android/release/libelectron2apk_rt.so",
    ));
    candidates.push(PathBuf::from(
        "target/aarch64-linux-android/debug/libelectron2apk_rt.so",
    ));

    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("libelectron2apk_rt.so"));
            candidates.push(dir.join("../aarch64-linux-android/release/libelectron2apk_rt.so"));
            candidates.push(dir.join("../../aarch64-linux-android/release/libelectron2apk_rt.so"));
        }
    }

    if let Some(home) = env::home_dir() {
        candidates.push(home.join(".electron2apk/libelectron2apk_rt.so"));
    }

    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }

    Err(
        "Could not locate libelectron2apk_rt.so. Prepare the sysroot with `./scripts/setup-sysroot.sh` and build with:\n  cargo build --release -p android-rt --target aarch64-linux-android"
            .into(),
    )
}

fn default_feature_set() -> BTreeSet<String> {
    ALL_DEFAULT_FEATURES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn run_cargo_android_build(
    ws_root: &Path,
    extra_args: &[&str],
    label: &str,
) -> Result<String, String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(ws_root).args([
        "build",
        "--release",
        "--locked",
        "-p",
        "android-rt",
        "--target",
        "aarch64-linux-android",
    ]);
    if cfg!(windows) && env::var_os("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER").is_none() {
        let ndk = find_ndk_clang(&find_sdk_root()?).ok_or_else(|| {
            "Android NDK not found. Install the NDK in the Android SDK or set ANDROID_NDK_HOME."
                .to_string()
        })?;
        cmd.env("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", ndk);
    }
    cmd.args(extra_args);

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

fn extract_cdylib_from_cargo_json(stdout: &str) -> Option<PathBuf> {
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("reason").and_then(|r| r.as_str()) != Some("compiler-artifact") {
            continue;
        }
        let target_name = v
            .get("target")
            .and_then(|t| t.get("name"))
            .and_then(|n| n.as_str());
        if target_name != Some("electron2apk_rt") {
            continue;
        }
        if let Some(files) = v.get("filenames").and_then(|f| f.as_array()) {
            for f in files {
                if let Some(s) = f.as_str() {
                    if s.ends_with(".so") {
                        return Some(PathBuf::from(s));
                    }
                }
            }
        }
    }
    None
}

pub fn ensure_default_runtime_so(ws_root: &Path) -> Result<PathBuf, String> {
    let expected = default_feature_set();
    let args = ["--message-format=json-render-diagnostics"];
    let stdout = run_cargo_android_build(ws_root, &args, "cargo build (default android-rt)")?;
    let mut so_path = extract_cdylib_from_cargo_json(&stdout).ok_or_else(|| {
        "Cargo did not report a cdylib .so artifact path for electron2apk_rt".to_string()
    })?;

    if !so_path.is_file() {
        return Err(format!(
            "Default runtime .so missing at Cargo-reported path {}",
            so_path.display()
        ));
    }

    let verified = inspect_runtime_so_features(&so_path)?;
    if verified.as_ref() != Some(&expected) {
        // An external tool/copy may have overwritten the output .so while Cargo's dep fingerprint
        // still matched; remove it and force Cargo to relink from its configured target directory.
        let _ = fs::remove_file(&so_path);
        let relink_stdout =
            run_cargo_android_build(ws_root, &args, "cargo build (relink default android-rt)")?;
        so_path = extract_cdylib_from_cargo_json(&relink_stdout).ok_or_else(|| {
            "Cargo did not report a cdylib .so artifact path after relinking electron2apk_rt"
                .to_string()
        })?;
    }

    if !so_path.is_file() {
        return Err(format!(
            "Default runtime .so missing after build at {}",
            so_path.display()
        ));
    }
    let verified = inspect_runtime_so_features(&so_path)?;
    if verified.as_ref() != Some(&expected) {
        return Err(format!(
            "Default runtime .so at {} has unexpected feature set {:?} (expected {:?})",
            so_path.display(),
            verified,
            expected
        ));
    }
    Ok(so_path)
}

pub fn compile_specialized_runtime_so(
    ws_root: &Path,
    active_caps: &[String],
    work_dir: &Path,
) -> Result<(PathBuf, Vec<String>), String> {
    let mut feats = Vec::new();
    for feat in ALL_DEFAULT_FEATURES {
        if active_caps.iter().any(|c| c == feat) {
            feats.push((*feat).to_string());
        }
    }
    let slug = if feats.is_empty() {
        "none".to_string()
    } else {
        feats.join("-")
    };
    let target_dir = cargo_target_directory(ws_root)
        .join("specialized")
        .join(&slug);
    let target_dir_str = target_dir.to_string_lossy().into_owned();
    let feat_csv = feats.join(",");

    let mut args = vec![
        "--target-dir",
        target_dir_str.as_str(),
        "--no-default-features",
        "--message-format=json-render-diagnostics",
    ];
    if !feats.is_empty() {
        args.push("--features");
        args.push(feat_csv.as_str());
    }

    let stdout = run_cargo_android_build(ws_root, &args, "cargo build --specialize")?;
    let built = extract_cdylib_from_cargo_json(&stdout).ok_or_else(|| {
        "Cargo did not report a specialized cdylib .so artifact path for electron2apk_rt"
            .to_string()
    })?;

    if !built.is_file() {
        return Err(format!("Specialized .so missing at {}", built.display()));
    }

    let expected_set: BTreeSet<String> = feats.iter().cloned().collect();
    let verified = inspect_runtime_so_features(&built)?;
    if verified.as_ref() != Some(&expected_set) {
        return Err(format!(
            "Specialized .so at {} has feature set {:?} instead of expected {:?}",
            built.display(),
            verified,
            expected_set
        ));
    }

    let copied = work_dir.join("libelectron2apk_rt.so");
    fs::copy(&built, &copied).map_err(|e| e.to_string())?;
    Ok((copied, feats))
}

/// Resolve the `libelectron2apk_rt.so` for a build with strict precedence:
/// `--runtime-so` > `ELECTRON2APK_RT_SO` > isolated `--specialize` target-dir > verified full-feature default.
pub fn resolve_runtime_for_build(
    explicit: Option<&Path>,
    specialize: bool,
    active_caps: &[String],
    work_dir: &Path,
) -> Result<(PathBuf, Option<Vec<String>>), String> {
    let env_val = env::var("ELECTRON2APK_RT_SO").ok();
    if let Some(p) = select_explicit_runtime_so(explicit, env_val.as_deref())? {
        return Ok((p, None));
    }

    if let Some(ws) = find_workspace_root() {
        if specialize {
            let (so, feats) = compile_specialized_runtime_so(&ws, active_caps, work_dir)?;
            return Ok((so, Some(feats)));
        }
        let default_so = ensure_default_runtime_so(&ws)?;
        let copied = work_dir.join("libelectron2apk_rt.so");
        fs::copy(&default_so, &copied).map_err(|e| e.to_string())?;
        return Ok((copied, None));
    }

    if specialize {
        return Err(
            "--specialize requires running inside an electron2apk source workspace with crates/android-rt."
                .into(),
        );
    }

    let so = find_runtime_so(None)?;
    let copied = work_dir.join("libelectron2apk_rt.so");
    fs::copy(&so, &copied).map_err(|e| e.to_string())?;
    Ok((copied, None))
}

pub fn ensure_debug_keystore(tc: &Toolchain) -> Result<PathBuf, String> {
    let home = env::home_dir()
        .ok_or_else(|| "Could not locate the user home directory".to_string())?;
    let dir = home.join(".electron2apk");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ks = dir.join("debug.keystore");
    if ks.is_file() {
        return Ok(ks);
    }

    let stage = tempfile::tempdir_in(&dir).map_err(|e| e.to_string())?;
    let staged_key = stage.path().join("debug.keystore");
    let out = tc
        .command(&tc.keytool)
        .args(["-genkeypair", "-v", "-keystore"])
        .arg(&staged_key)
        .args([
            "-alias",
            "androiddebugkey",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "10000",
            "-storepass",
            "android",
            "-keypass",
            "android",
            "-dname",
            "CN=Electron2Apk Debug,O=Electron2Apk,C=US",
        ])
        .output()
        .map_err(|e| format!("Failed running keytool: {e}"))?;

    if !out.status.success() {
        return Err(format!(
            "keytool failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let staged_key = tempfile::TempPath::try_from_path(staged_key).map_err(|e| e.to_string())?;
    if let Err(err) = staged_key.persist_noclobber(&ks) {
        if !ks.is_file() {
            return Err(format!("Failed saving debug keystore {}: {err}", ks.display()));
        }
    }
    Ok(ks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_selection_precedence_and_elf_feature_detection() {
        let dir = std::env::temp_dir().join(format!(
            "e2a-tc-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1)
        ));
        fs::create_dir_all(&dir).unwrap();
        let explicit_so = dir.join("explicit.so");
        let env_so = dir.join("env.so");
        let full_so = dir.join("full.so");
        let spec_so = dir.join("zlib_only.so");
        let legacy_so = dir.join("legacy.so");

        fs::write(
            &explicit_so,
            b"\x7fELF__e2a_rt_marker_v1\0__e2a_cap_keytar\0",
        )
        .unwrap();
        fs::write(&env_so, b"\x7fELF__e2a_rt_marker_v1\0__e2a_cap_sqlite\0").unwrap();
        fs::write(
            &full_so,
            b"\x7fELF__e2a_rt_marker_v1\0__e2a_cap_keytar\0__e2a_cap_pty\0__e2a_cap_sqlite\0__e2a_cap_zlib\0",
        )
        .unwrap();
        fs::write(&spec_so, b"\x7fELF__e2a_rt_marker_v1\0__e2a_cap_zlib\0").unwrap();
        fs::write(&legacy_so, b"\x7fELF_no_marker").unwrap();

        // Explicit --runtime-so overrides ELECTRON2APK_RT_SO
        let chosen = select_explicit_runtime_so(
            Some(&explicit_so),
            Some(env_so.to_str().unwrap()),
        )
        .unwrap();
        assert_eq!(chosen.as_deref(), Some(explicit_so.as_path()));

        // ELECTRON2APK_RT_SO applies when --runtime-so is omitted
        let chosen_env =
            select_explicit_runtime_so(None, Some(env_so.to_str().unwrap())).unwrap();
        assert_eq!(chosen_env.as_deref(), Some(env_so.as_path()));

        // Empty env var falls through to managed resolution
        assert_eq!(select_explicit_runtime_so(None, Some("   ")).unwrap(), None);

        // ELF feature marker inspection distinguishes full, specialized, and legacy .so binaries
        assert_eq!(
            inspect_runtime_so_features(&full_so).unwrap(),
            Some(default_feature_set())
        );
        let mut just_zlib = BTreeSet::new();
        just_zlib.insert("zlib".to_string());
        assert_eq!(inspect_runtime_so_features(&spec_so).unwrap(), Some(just_zlib));
        assert_eq!(inspect_runtime_so_features(&legacy_so).unwrap(), None);

        let cargo_json = concat!(
            r#"{"reason":"compiler-artifact","target":{"name":"other"},"filenames":["/tmp/x/libother.rlib"]}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"name":"electron2apk_rt"},"filenames":["/tmp/custom target/aarch64-linux-android/release/libelectron2apk_rt.d","/tmp/custom target/aarch64-linux-android/release/libelectron2apk_rt.so"]}"#
        );
        assert_eq!(
            extract_cdylib_from_cargo_json(cargo_json),
            Some(PathBuf::from(
                "/tmp/custom target/aarch64-linux-android/release/libelectron2apk_rt.so"
            ))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
