mod apk_builder;
mod convert;
mod inspector;
mod mirror;
mod parity;
mod passport;
mod repair;
mod reports;
mod ship;
mod templates;
mod toolchain;
mod touch;

use apk_builder::{build_apk, BuildOptions};
use asar_core::{
    analyze_dir, inspect_asar, pack_asar, resolve_input, stage_input, CapabilityStatus,
    StartupViability,
};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::time::{SystemTime, UNIX_EPOCH};
use sha2::{Digest, Sha256};
use toolchain::{find_runtime_so, Toolchain};

/// Formats raw digest bytes as lowercase hexadecimal.
pub(crate) fn bytes_to_hex(bytes: impl AsRef<[u8]>) -> String {
    use std::fmt::Write as _;
    bytes.as_ref().iter().fold(String::with_capacity(bytes.as_ref().len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Computes the lowercase hex-encoded SHA-256 digest of `bytes`.
pub(crate) fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    bytes_to_hex(Sha256::digest(bytes))
}

#[cfg(test)]
mod hex_tests {
    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            super::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

#[derive(Parser)]
#[command(
    name = "electron2apk",
    version,
    about = "Lightweight Rust-powered Electron compatibility runtime and Android APK compiler"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Verify Java, Android SDK build-tools, Rust runtime .so, and ADB devices
    Doctor,
    /// Inspect an .asar, .dmg, .zip, .app, or Electron folder with 4-metric compatibility analysis
    Inspect {
        /// Path to app.asar, MyApp.dmg, MyApp.zip, MyApp.app, or unpacked Electron folder
        input: PathBuf,
    },
    /// Scan Electron and Node API use and emit the typed IPC contract
    Autopsy {
        input: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        format: reports::ReportFormat,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Compare the actual Electron input, extracted payload, and APK sizes
    Bloat {
        input: PathBuf,
        apk: PathBuf,
    },
    /// Compare seeded generated cases in Node.js and the Boa runtime
    Parity {
        #[arg(long, default_value_t = 2026)]
        seed: u64,
        #[arg(long, default_value_t = 32)]
        cases: usize,
        #[arg(long, default_value = "dist/parity")]
        output: PathBuf,
        /// Add the large-buffer boundary case
        #[arg(long)]
        large_buffer: bool,
    },
    /// Build a verified APK and offer it over a one-download LAN link
    Ship {
        input: PathBuf,
        #[arg(long)]
        keystore: Option<PathBuf>,
        #[arg(long)]
        touch: bool,
        #[arg(long)]
        adb: bool,
        #[arg(short, long, default_value = "dist/ship.apk")]
        output: PathBuf,
        #[arg(long)]
        bind: Option<std::net::IpAddr>,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long, default_value_t = 180)]
        timeout: u64,
    },
    /// Inspect opt-in IPC and memory telemetry from Android logcat
    Inspector {
        #[arg(long)]
        device: Option<String>,
        /// Summarize a telemetry log file instead of attaching to a device
        #[arg(long)]
        replay: Option<PathBuf>,
    },
    /// Run differential conformance tests comparing host Node.js vs electron2apk (Rust + Boa)
    Conformance {
        /// Path to conformance JS ESM suite
        #[arg(long, default_value = "conformance/suite.mjs")]
        suite: PathBuf,
        /// Markdown report output path
        #[arg(long, default_value = "conformance/REPORT.md")]
        report: PathBuf,
    },
    /// Pack an Electron project directory into an .asar archive
    PackAsar {
        /// Source directory containing package.json
        dir: PathBuf,
        /// Output .asar path
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Compile an Electron app into a signed, 16KB-aligned arm64-v8a Android APK
    Build {
        /// Path to app.asar, MyApp.dmg, MyApp.zip, MyApp.app, or Electron directory
        input: PathBuf,
        /// Output .apk path
        #[arg(short, long)]
        output: PathBuf,
        /// Android applicationId / package name (e.g. dev.kirowin.voltpad)
        #[arg(long)]
        package: Option<String>,
        /// Display name on Android launcher
        #[arg(long)]
        name: Option<String>,
        /// Explicit path to libelectron2apk_rt.so
        #[arg(long)]
        runtime_so: Option<PathBuf>,
        /// Disable long-press right-click mobile touch adaptation
        #[arg(long)]
        no_mobile_adapt: bool,
        /// Compile a feature-specialized libelectron2apk_rt.so stripping unused native adapters
        #[arg(long)]
        specialize: bool,
        /// Install APK onto connected ADB device after building
        #[arg(long)]
        install: bool,
        /// Launch app on connected ADB device after installing
        #[arg(long)]
        run: bool,
        /// ADB device serial (e.g. 192.168.1.38:38937)
        #[arg(long)]
        device: Option<String>,
        /// Package developer-approved compatibility adapters from a repair workspace
        #[arg(long, value_name = "REPAIR_WORKSPACE")]
        adapters: Option<PathBuf>,
        /// JSON file with reviewed exact invoke, send, or receive channel names
        #[arg(long, value_name = "JSON")]
        ipc_allow: Option<PathBuf>,
        /// Add the opt-in touch overlay
        #[arg(long)]
        touch: bool,
        /// Comma-separated selection of menus, shortcuts, gestures, and back
        #[arg(long, requires = "touch")]
        touch_features: Option<String>,
        /// Enable structured IPC and memory telemetry for the inspector
        #[arg(long)]
        telemetry: bool,
        /// Include a generated parity report summary in the build result
        #[arg(long)]
        parity_report: Option<PathBuf>,
        /// Automatically generate a signed TrustDNA passport into this directory after building
        #[arg(long, value_name = "DIR")]
        passport: Option<PathBuf>,
        /// Lazarus Registry used to sign and link adapter provenance when --passport is set
        #[arg(long, value_name = "DIR")]
        registry: Option<PathBuf>,
    },
    /// Autonomous Compatibility Repair Engine: capture gaps, generate + differentially test adapters
    Repair {
        #[command(subcommand)]
        action: RepairAction,
    },
    /// TrustDNA: signed compatibility passport for a built APK
    Passport {
        #[command(subcommand)]
        action: PassportAction,
    },
    /// Lazarus Registry: signed, versioned store of approved compatibility adapters
    Registry {
        /// Registry directory (default: $E2A_REGISTRY or ~/.electron2apk/registry)
        #[arg(long, global = true, value_name = "DIR")]
        root: Option<PathBuf>,
        #[command(subcommand)]
        action: RegistryAction,
    },
    /// Resumable pipeline: analyze -> repair (approval gate) -> build -> passport -> mirror -> report
    Convert {
        input: PathBuf,
        #[arg(short, long, default_value = "dist/convert")]
        output: PathBuf,
        /// Ghost Mirror workflow to verify the converted runtime against a desktop reference
        #[arg(long)]
        workflow: Option<PathBuf>,
        /// Lazarus Registry for adapter reuse and the passport signing identity
        #[arg(long)]
        registry: Option<PathBuf>,
        #[arg(long)]
        skip_repair: bool,
        /// Ignore saved stage state and start over
        #[arg(long)]
        force: bool,
    },
    /// Ghost Mirror: replay one workflow on a desktop reference and the APK runtime, then compare
    Mirror {
        #[command(subcommand)]
        action: MirrorAction,
    },
}

#[derive(Subcommand)]
enum MirrorAction {
    /// Record the workflow on both targets, compare steps and userData state, write a golden
    Compare {
        input: PathBuf,
        #[arg(long)]
        workflow: PathBuf,
        #[arg(short, long, default_value = "dist/mirror")]
        output: PathBuf,
        /// Node.js binary for the desktop reference
        #[arg(long)]
        node: Option<String>,
    },
    /// Regression test: replay a golden on the APK runtime and fail on any divergence
    Check {
        input: PathBuf,
        #[arg(long)]
        golden: PathBuf,
    },
}

#[derive(Subcommand)]
enum PassportAction {
    /// Inspect an APK and write a signed passport, reports, SBOM, and verification manifest
    Generate {
        apk: PathBuf,
        #[arg(short, long, default_value = "dist/passport")]
        output: PathBuf,
        /// Original Electron input, used for the input hash and static analysis
        #[arg(long)]
        input: Option<PathBuf>,
        /// Registry directory: its identity signs the passport and its entries link adapter provenance
        #[arg(long, value_name = "DIR")]
        registry: Option<PathBuf>,
        /// Hex signing key file (alternative to --registry)
        #[arg(long)]
        key: Option<PathBuf>,
        /// Attach a file as evidence: category=path (hashed, not interpreted). Repeatable
        #[arg(long = "evidence")]
        evidence: Vec<String>,
    },
    /// Check a passport against an APK: signature, trusted signer, APK hash, recorded facts
    Verify {
        apk: PathBuf,
        passport: PathBuf,
        /// Trusted public key (hex or file). Repeatable
        #[arg(long = "trusted-key")]
        trusted_key: Vec<String>,
        /// Also trust the keys in this registry
        #[arg(long, value_name = "DIR")]
        registry: Option<PathBuf>,
        /// Accept a valid signature from a signer that is not trusted
        #[arg(long)]
        allow_untrusted: bool,
    },
    /// Print a passport
    Inspect { passport: PathBuf },
    /// List the differences between two passports
    Compare { a: PathBuf, b: PathBuf },
    /// Render a passport as md, html, cyclonedx, manifest, attestation, or qr
    Export {
        passport: PathBuf,
        #[arg(long, default_value = "md")]
        format: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Render a terminal QR lookup code for a signed passport
    Qr { passport: PathBuf },
    /// Build an input twice and compare deterministic APK/runtime/policy facts
    Reproduce { input: PathBuf },
}

#[derive(Subcommand)]
enum RegistryAction {
    /// Create the registry and its local signing identity
    Init,
    /// List registered adapters
    List,
    /// Search adapters by module name or API signature
    Search { query: String },
    /// Publish a developer-approved adapter from a repair workspace
    Publish {
        /// Repair workspace holding the approved adapter
        workspace: PathBuf,
        /// Module specifier, e.g. electron-store
        module: String,
        /// Adapter version (default: next patch, or 1.0.0)
        #[arg(long)]
        version: Option<String>,
        /// Semver range of the desktop module versions this adapter was tested for
        #[arg(long, default_value = "*")]
        module_versions: String,
        #[arg(long, default_value_t = 26)]
        min_android_api: u32,
        /// Native capability the adapter needs (repeatable)
        #[arg(long = "capability")]
        capabilities: Vec<String>,
        /// Known limitation to record (repeatable)
        #[arg(long = "limitation")]
        limitations: Vec<String>,
        /// Required adapter as id@semver-range (repeatable)
        #[arg(long = "depends-on")]
        depends_on: Vec<String>,
    },
    /// Check signature, source hash, policy gate, constraints, and revocation for id@version
    Verify {
        target: String,
        /// Move the entry to quarantine if an integrity check fails
        #[arg(long)]
        quarantine: bool,
    },
    /// Show which registry adapters could apply to an application's unresolved modules
    Resolve {
        input: PathBuf,
        #[arg(long, default_value_t = 26)]
        android_api: u32,
        #[arg(long)]
        allow_unknown_version: bool,
    },
    /// Import signed entries from another registry directory or http:// URL
    Sync {
        from: String,
        /// Bearer token when syncing from an authenticated http:// registry
        #[arg(long)]
        token: Option<String>,
        /// Also apply the remote's revocations
        #[arg(long)]
        apply_revocations: bool,
    },
    /// Serve this registry over authenticated HTTP (GET /v1/bundle.json)
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        bind: std::net::IpAddr,
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Required Bearer token clients must supply
        #[arg(long)]
        token: String,
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        #[arg(long, default_value_t = 16)]
        max_requests: usize,
    },
    /// Encrypt identity/signing.key at rest using E2A_KEY_PASSPHRASE (ChaCha20-Poly1305)
    ProtectKey,
    /// Rotate the local signing key and emit a signed delegation certificate
    RotateKey {
        #[arg(long, default_value_t = 90)]
        days: u64,
    },
    /// Delegate signing authority to another Ed25519 public key for a module scope
    Delegate {
        #[arg(long)]
        to_pubkey: String,
        #[arg(long, default_value = "*")]
        scope: String,
        #[arg(long, default_value_t = 30)]
        days: u64,
    },
    /// Revoke id@version so it can no longer be reused
    Revoke {
        target: String,
        #[arg(long)]
        reason: String,
    },
    /// Cap resolution at the previous non-revoked version of an adapter
    Rollback { id: String },
    /// Add a trusted signer (public key hex or .pub file)
    Trust { key: String },
    /// Show registry counts and recorded reuse events
    Stats,
}

fn cmd_passport(action: PassportAction) -> Result<(), String> {
    match action {
        PassportAction::Generate { apk, output, input, registry, key, evidence } => {
            let evidence = evidence.iter().map(|e| passport::parse_evidence_arg(e)).collect::<Result<Vec<_>, _>>()?;
            passport::cmd_generate(&passport::GenerateOptions { apk, output_dir: output, input, registry, key, evidence })
        }
        PassportAction::Verify { apk, passport: p, trusted_key, registry, allow_untrusted } => {
            let keys = passport::trusted_keys_from(&trusted_key, registry.as_deref())?;
            passport::cmd_verify(&apk, &p, &keys, allow_untrusted)
        }
        PassportAction::Inspect { passport: p } => passport::cmd_inspect(&p),
        PassportAction::Compare { a, b } => passport::cmd_compare(&a, &b),
        PassportAction::Export { passport: p, format, output } => passport::cmd_export(&p, &format, output.as_deref()),
        PassportAction::Qr { passport: p } => passport::cmd_qr(&p),
        PassportAction::Reproduce { input } => passport::cmd_reproduce(&input),
    }
}

fn cmd_registry(root: Option<PathBuf>, action: RegistryAction) -> Result<(), String> {
    use repair::registry::{self as reg, PublishOutcome, PublishRequest, Registry};
    let root = root.unwrap_or_else(reg::default_root);
    if let RegistryAction::Init = action {
        let r = Registry::init(&root)?;
        println!("Registry ready at {}", r.root().display());
        println!("  signing key id : {}", r.local_key_id()?);
        println!("  The private key is stored in identity/signing.key and is never synced or exported.");
        return Ok(());
    }
    let r = Registry::open(&root)?;
    match action {
        RegistryAction::Init => Ok(()),
        RegistryAction::List => reg::cmd_list(&r, None),
        RegistryAction::Search { query } => reg::cmd_list(&r, Some(&query)),
        RegistryAction::Publish {
            workspace,
            module,
            version,
            module_versions,
            min_android_api,
            capabilities,
            limitations,
            depends_on,
        } => {
            let mut dependencies = Vec::new();
            for d in depends_on {
                let (id, req) = d.split_once('@').ok_or_else(|| format!("--depends-on '{d}' must look like id@range"))?;
                dependencies.push(reg::model::Dependency { id: id.into(), req: req.into() });
            }
            match r.publish(&PublishRequest {
                workspace: &workspace,
                spec: &module,
                version,
                module_versions,
                min_android_api,
                capabilities,
                limitations,
                dependencies,
            })? {
                PublishOutcome::Published(e) => {
                    println!("Published {} [{}]", e.key(), e.evidence.confidence().label());
                    println!("  source sha256 : {}", e.source_sha256);
                    println!("  evidence      : {}", e.evidence.summary);
                    for l in &e.known_limitations {
                        println!("  limitation    : {l}");
                    }
                    Ok(())
                }
                PublishOutcome::Duplicate(k) => {
                    println!("Already registered as {k} (identical source bytes); nothing new published.");
                    Ok(())
                }
            }
        }
        RegistryAction::Verify { target, quarantine } => reg::cmd_verify(&r, &target, quarantine),
        RegistryAction::Resolve { input, android_api, allow_unknown_version } => {
            reg::cmd_resolve(&r, &input, android_api, allow_unknown_version)
        }
        RegistryAction::Sync { from, token, apply_revocations } => {
            let rep = if from.starts_with("http://") {
                r.sync_http(&from, token.as_deref(), apply_revocations)?
            } else {
                r.sync_from(Path::new(&from), apply_revocations)?
            };
            println!("Sync from {from}");
            println!("  imported    : {}", rep.imported.len());
            for k in &rep.imported {
                println!("    + {k}");
            }
            println!("  duplicates  : {}", rep.duplicates.len());
            println!("  quarantined : {}", rep.quarantined.len());
            for (k, why) in &rep.quarantined {
                println!("    ! {k}: {why}");
            }
            if !rep.revocations_applied.is_empty() {
                println!("  revocations applied : {}", rep.revocations_applied.join(", "));
            }
            if !rep.revocations_skipped.is_empty() {
                println!("  revocations NOT applied (use --apply-revocations): {}", rep.revocations_skipped.join(", "));
            }
            Ok(())
        }
        RegistryAction::Revoke { target, reason } => {
            let key = r.revoke(&target, &reason)?;
            println!("Revoked {key}: {reason}");
            Ok(())
        }
        RegistryAction::Rollback { id } => {
            let to = r.rollback(&id)?;
            println!("Resolution for '{id}' is now capped at {to}");
            Ok(())
        }
        RegistryAction::Trust { key } => {
            let id = r.trust_key(&key)?;
            println!("Trusted signer {id}");
            Ok(())
        }
        RegistryAction::Serve { bind, port, token, timeout, max_requests } => {
            let listener = std::net::TcpListener::bind((bind, port)).map_err(|e| e.to_string())?;
            let addr = listener.local_addr().map_err(|e| e.to_string())?;
            println!("Serving Lazarus Registry on http://{addr}/v1/bundle.json (Bearer auth enabled)");
            let n = reg::serve_http_once_or_until(listener, &r, &token, max_requests, std::time::Duration::from_secs(timeout))?;
            println!("Registry server handled {n} request(s).");
            Ok(())
        }
        RegistryAction::ProtectKey => {
            let pass = std::env::var("E2A_KEY_PASSPHRASE")
                .map_err(|_| "Set E2A_KEY_PASSPHRASE before running `registry protect-key`".to_string())?;
            let kid = r.protect_key(&pass)?;
            println!("Encrypted identity/signing.key (keyId={kid}) with ChaCha20-Poly1305.");
            Ok(())
        }
        RegistryAction::RotateKey { days } => {
            let (old_id, new_id) = r.rotate_key(days)?;
            println!("Rotated signing key: {old_id} -> {new_id} (delegation valid {days} days)");
            Ok(())
        }
        RegistryAction::Delegate { to_pubkey, scope, days } => {
            let cert = r.delegate_key(&to_pubkey, &scope, days)?;
            println!("Delegated '{}' to key {} for {days} days (signed by {})", cert.scope, cert.delegate_key_id, cert.delegator_key_id);
            Ok(())
        }
        RegistryAction::Stats => reg::cmd_stats(&r),
    }
}

#[derive(Subcommand)]
enum RepairAction {
    /// Launch the app, detect unsupported APIs, generate and test adapters, replay, and request approval
    Run {
        /// Path to app.asar, MyApp.dmg, MyApp.zip, MyApp.app, or Electron folder
        input: PathBuf,
        /// Repair workspace directory (state, candidates, Kiro specs, approved adapters)
        #[arg(long, default_value = "e2a-repair")]
        workspace: PathBuf,
        /// Additional gap reports to merge (device __e2a_compat_gaps.json or `repair pull` output)
        #[arg(long = "gaps")]
        gaps: Vec<PathBuf>,
        /// IPC workload to replay against the main process (JSON: {settleMs, steps:[{invoke|send|waitMs}]})
        #[arg(long)]
        workload: Option<PathBuf>,
        /// Candidate generator: `builtin` (default) or a shell command (e.g. a Kiro CLI wrapper)
        #[arg(long)]
        generator: Option<String>,
        /// Desktop reference runtime: Node.js (default) or an Electron binary (run as Node)
        #[arg(long)]
        reference_bin: Option<String>,
        /// Directory whose node_modules holds the real desktop modules (default: input dir or cwd)
        #[arg(long)]
        reference_dir: Option<PathBuf>,
        /// Maximum generate → test iterations per module
        #[arg(long, default_value_t = 3)]
        max_attempts: u32,
        /// Restrict repair to these module specifiers (repeatable)
        #[arg(long = "module")]
        modules: Vec<String>,
        /// Never prompt for approval (leave passing candidates awaiting approval)
        #[arg(long)]
        no_prompt: bool,
        /// Regenerate modules that were already approved or rejected
        #[arg(long)]
        force: bool,
        /// Consult this Lazarus Registry before generating (reuse needs verification and a passing run here)
        #[arg(long, value_name = "DIR")]
        registry: Option<PathBuf>,
        /// Approve a reused adapter automatically only if it is differential-verified and passes differentially here
        #[arg(long, requires = "registry")]
        registry_auto_approve: bool,
        /// Target Android API level used for registry compatibility checks
        #[arg(long, default_value_t = 26)]
        android_api: u32,
        /// Let registry entries apply when the application's module version cannot be determined
        #[arg(long)]
        allow_unknown_version: bool,
    },
    /// Re-test a module's adapter.js after editing it (e.g. via the generated Kiro spec)
    Verify {
        module: String,
        #[arg(long, default_value = "e2a-repair")]
        workspace: PathBuf,
        #[arg(long)]
        reference_bin: Option<String>,
        #[arg(long)]
        reference_dir: Option<PathBuf>,
    },
    /// Approve a tested adapter (pins its SHA-256 for packaging)
    Approve {
        module: String,
        #[arg(long, default_value = "e2a-repair")]
        workspace: PathBuf,
    },
    /// Reject an adapter so it is never packaged
    Reject {
        module: String,
        #[arg(long, default_value = "e2a-repair")]
        workspace: PathBuf,
    },
    /// Show repair status for every module in a workspace
    Status {
        #[arg(long, default_value = "e2a-repair")]
        workspace: PathBuf,
    },
    /// Pull structured gap traces from a device's logcat into a gap report
    Pull {
        #[arg(short, long, default_value = "e2a-device-gaps.json")]
        output: PathBuf,
        /// ADB device serial
        #[arg(long)]
        device: Option<String>,
        /// Clear logcat after pulling
        #[arg(long)]
        clear: bool,
    },
}

fn cmd_repair(action: RepairAction) -> Result<(), String> {
    match action {
        RepairAction::Run {
            input,
            workspace,
            gaps,
            workload,
            generator,
            reference_bin,
            reference_dir,
            max_attempts,
            modules,
            no_prompt,
            force,
            registry,
            registry_auto_approve,
            android_api,
            allow_unknown_version,
        } => repair::cmd_run(&repair::RunOptions {
            registry,
            registry_auto_approve,
            registry_android_api: android_api,
            registry_allow_unknown_version: allow_unknown_version,
            input,
            workspace,
            gaps_files: gaps,
            workload,
            generator: repair::generator::Generator::parse(generator.as_deref()),
            reference_bin,
            reference_dir,
            max_attempts,
            modules,
            no_prompt,
            force,
        }),
        RepairAction::Verify {
            module,
            workspace,
            reference_bin,
            reference_dir,
        } => repair::cmd_verify(&workspace, &module, reference_bin, reference_dir),
        RepairAction::Approve { module, workspace } => repair::cmd_approve(&workspace, &module),
        RepairAction::Reject { module, workspace } => repair::cmd_reject(&workspace, &module),
        RepairAction::Status { workspace } => repair::cmd_status(&workspace),
        RepairAction::Pull {
            output,
            device,
            clear,
        } => repair::cmd_pull(device.as_deref(), &output, clear),
    }
}

fn fmt_bytes(b: u64) -> String {
    const MB: f64 = 1024.0 * 1024.0;
    const KB: f64 = 1024.0;
    if b as f64 >= MB {
        format!("{:.2} MB", b as f64 / MB)
    } else if b as f64 >= KB {
        format!("{:.1} KB", b as f64 / KB)
    } else {
        format!("{b} B")
    }
}

fn cmd_doctor() -> Result<(), String> {
    println!("electron2apk doctor");
    println!("-------------------");
    let tc = Toolchain::discover()?;
    println!("  [OK] JAVA_HOME     : {}", tc.java_home.display());
    println!("  [OK] android.jar   : {}", tc.android_jar.display());
    println!("  [OK] build-tools   : {}", tc.build_tools_dir.display());
    println!(
        "  [OK] NDK/Sysroot   : {}",
        tc.ndk_clang
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "Not found (only needed to recompile android-rt)".into())
    );
    match find_runtime_so(None) {
        Ok(so) => {
            let sz = fs::metadata(&so).map(|m| m.len()).unwrap_or(0);
            println!("  [OK] runtime .so   : {} ({})", so.display(), fmt_bytes(sz));
        }
        Err(e) => println!("  [WARN] runtime .so : {e}"),
    }
    if let Some(ref adb) = tc.adb {
        println!("  [OK] adb           : {}", adb.display());
        if let Ok(out) = tc.command(adb).args(["devices", "-l"]).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
                let l = line.trim();
                if !l.is_empty() {
                    println!("       device        : {l}");
                }
            }
        }
    } else {
        println!("  [WARN] adb         : not found");
    }
    Ok(())
}

fn cmd_inspect(input: &PathBuf) -> Result<(), String> {
    let (kind, resolved, _bundle_bytes) =
        resolve_input(input).map_err(|e| format!("Inspect error: {e}"))?;

    let stage_dir = std::env::temp_dir().join(format!(
        "electron2apk-inspect-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1)
    ));

    let staged = stage_input(input, &stage_dir).map_err(|e| format!("Stage error: {e}"))?;
    let m = &staged.manifest;
    let compat = &m.compatibility;

    println!("electron2apk inspect");
    println!("--------------------");
    println!("  Input         : {} ({:?})", input.display(), kind);
    println!("  Resolved      : {}", resolved.display());
    println!("  App Name      : {} (v{})", m.product_name, m.version);
    println!("  Main Script   : {}", m.main_script);
    println!(
        "  Preload       : {}",
        m.preload_script.as_deref().unwrap_or("(none detected)")
    );
    println!("  Entry HTML    : {}", m.entry_html);
    println!("  Files         : {} ({})", m.files_count, fmt_bytes(m.payload_bytes));
    if let (Some(total), Some(saved), Some(pct)) = (m.bundle_bytes, m.bloat_bytes, m.bloat_percent)
    {
        println!(
            "  Desktop Size  : {}  ->  Stripped Chromium/Electron bloat: {} ({:.1}% saved)",
            fmt_bytes(total),
            fmt_bytes(saved),
            pct
        );
    } else if resolved.is_file() {
        if let Ok(info) = inspect_asar(&resolved) {
            println!("  ASAR Archive  : {}", fmt_bytes(info.archive_size));
        }
    }

    let viability_label = match compat.startup_viability {
        StartupViability::Ready => "READY",
        StartupViability::NeedsReview => "NEEDS_REVIEW",
        StartupViability::Blocked => "BLOCKED",
    };

    println!("\n4-Metric Compatibility Report:");
    println!(
        "  1. Dependency Coverage   : {}%  [formula: round(({} + {}) / {} * 100)]",
        compat.dependency_coverage_pct,
        compat.supported_count,
        compat.adapter_count,
        compat.supported_count + compat.adapter_count + compat.unsupported_count
    );
    println!("  2. Startup Viability     : {viability_label}");
    if !compat.blocking_reasons.is_empty() {
        for r in &compat.blocking_reasons {
            println!("       - {r}");
        }
    }
    println!("  3. Core API Conformance  : {}", compat.api_conformance_summary);
    println!("  4. Functional Status     : {}", compat.functional_status);
    println!(
        "  Specialized Capabilities : [{}]",
        compat.active_capabilities.join(", ")
    );

    if !compat.items.is_empty() {
        println!("\n  Detected Capabilities ({} total):", compat.items.len());
        for item in &compat.items {
            let tag = match item.status {
                CapabilityStatus::Supported => "SUPPORTED  ",
                CapabilityStatus::AdapterProvided => "ADAPTER    ",
                CapabilityStatus::Unsupported => "UNSUPPORTED",
            };
            println!(
                "    [{tag}] {:<24} ({:<18}) — {}",
                item.name, item.category, item.note
            );
        }
    }

    let _ = fs::remove_dir_all(&stage_dir);
    let _ = analyze_dir;
    Ok(())
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct ConformanceCase {
    category: String,
    name: String,
    ok: bool,
    value: serde_json::Value,
    error_code: Option<String>,
}

fn cmd_conformance(suite: &Path, report_out: &Path) -> Result<(), String> {
    if !suite.is_file() {
        return Err(format!("Conformance suite not found: {}", suite.display()));
    }
    let node_bin = repair::find_node_bin();
    let node_ver_out = Command::new(&node_bin)
        .arg("--version")
        .output()
        .map_err(|e| format!("Failed launching {node_bin}: {e}"))?;
    let node_ver = String::from_utf8_lossy(&node_ver_out.stdout).trim().to_string();

    let node_out = Command::new(&node_bin)
        .arg(suite)
        .output()
        .map_err(|e| format!("Failed running {node_bin} {}: {e}", suite.display()))?;
    if !node_out.status.success() {
        return Err(format!(
            "Node.js conformance run failed:\n{}",
            String::from_utf8_lossy(&node_out.stderr)
        ));
    }
    let node_cases: Vec<ConformanceCase> = serde_json::from_slice(&node_out.stdout)
        .map_err(|e| format!("Failed parsing Node.js JSON output: {e}"))?;

    let tmp_dir = std::env::temp_dir().join(format!(
        "e2a-conformance-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1)
    ));
    fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
    let rt_json = electron2apk_rt::run_conformance_script(suite, &tmp_dir)?;
    let _ = fs::remove_dir_all(&tmp_dir);
    let rt_cases: Vec<ConformanceCase> = serde_json::from_str(&rt_json)
        .map_err(|e| format!("Failed parsing electron2apk JSON output: {e}"))?;

    if node_cases.is_empty() || node_cases.len() != rt_cases.len() {
        return Err(format!(
            "Expected matching nonempty conformance results. Node returned {} case(s), and the runtime returned {}.",
            node_cases.len(),
            rt_cases.len()
        ));
    }

    let mut per_cat: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut mismatches = Vec::new();

    for (n, r) in node_cases.iter().zip(rt_cases.iter()) {
        let entry = per_cat.entry(n.category.clone()).or_insert((0, 0));
        entry.1 += 1;
        if n == r {
            entry.0 += 1;
        } else {
            mismatches.push((n, r));
        }
    }

    let total = node_cases.len();
    let passed = total - mismatches.len();
    let pct = (passed as f64 / total as f64) * 100.0;

    println!("electron2apk differential conformance (Node.js {node_ver} vs Rust + Boa)");
    println!("---------------------------------------------------------------------");
    for (cat, (p, t)) in &per_cat {
        println!("  {:<12}: {p}/{t} passing", cat);
    }
    println!("  Total       : {passed}/{total} ({pct:.1}%)");

    let mut md = String::new();
    md.push_str("# `electron2apk` Differential Conformance Report\n\n");
    md.push_str(&format!(
        "Differential execution of `{}` on host **Node.js `{node_ver}`** vs **`android-rt` (`BoaMainEngine`)**.\n\n",
        suite.display()
    ));
    md.push_str(&format!("**Result:** **{passed}/{total} ({pct:.1}%) identical**\n\n"));
    md.push_str("| Category | Passed | Total | Parity |\n| :--- | :---: | :---: | :---: |\n");
    for (cat, (p, t)) in &per_cat {
        let cpct = (*p as f64 / *t as f64) * 100.0;
        md.push_str(&format!("| `{cat}` | {p} | {t} | {cpct:.1}% |\n"));
    }
    if !mismatches.is_empty() {
        md.push_str("\n## Mismatches\n\n");
        for (n, r) in &mismatches {
            md.push_str(&format!(
                "- `{}:{}` — Node `{:?}` vs electron2apk `{:?}`\n",
                n.category, n.name, n, r
            ));
        }
    }
    if let Some(parent) = report_out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    fs::write(report_out, &md).map_err(|e| e.to_string())?;
    println!("  Report      : {}", report_out.display());

    if !mismatches.is_empty() {
        return Err(format!("{}/{} conformance cases mismatched", mismatches.len(), total));
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Doctor => cmd_doctor(),
        Commands::Inspect { input } => cmd_inspect(&input),
        Commands::Autopsy { input, format, output } => {
            reports::autopsy(&input, format, output.as_deref())
        }
        Commands::Bloat { input, apk } => reports::bloat(&input, &apk),
        Commands::Parity { seed, cases, output, large_buffer } => {
            parity::run(seed, cases, &output, large_buffer)
        }
        Commands::Ship { input, keystore, touch: enable_touch, adb, output, bind, port, timeout } => {
            ship::run(BuildOptions {
                input, output, runtime_so: None, package_id: None, app_name: None,
                mobile_adapt: true, specialize: false, install: adb, run: false,
                device: None, adapters: None, ipc_allow: None,
                touch: touch::Features::parse(enable_touch, None).unwrap_or_default(),
                telemetry: false, signing_keystore: keystore, parity_report: None,
            }, bind, port, timeout)
        }
        Commands::Inspector { device, replay } => inspector::run(device.as_deref(), replay.as_deref()),
        Commands::Conformance { suite, report } => cmd_conformance(&suite, &report),
        Commands::Repair { action } => cmd_repair(action),
        Commands::Registry { root, action } => cmd_registry(root, action),
        Commands::Passport { action } => cmd_passport(action),
        Commands::Convert { input, output, workflow, registry, skip_repair, force } => convert::cmd_convert(&convert::ConvertOptions {
            input, out: output, workflow, registry, skip_repair, force,
        }),
        Commands::Mirror { action } => match action {
            MirrorAction::Compare { input, workflow, output, node } => mirror::cmd_compare(&input, &workflow, &output, node),
            MirrorAction::Check { input, golden } => mirror::cmd_check(&input, &golden),
        },
        Commands::PackAsar { dir, output } => pack_asar(&dir, &output)
            .map(|info| {
                println!(
                    "Packed {} files ({}) -> {} ({})",
                    info.entries.len(),
                    fmt_bytes(info.total_payload_bytes),
                    output.display(),
                    fmt_bytes(info.archive_size)
                );
            })
            .map_err(|e| format!("pack-asar failed: {e}")),
        Commands::Build {
            input,
            output,
            package,
            name,
            runtime_so,
            no_mobile_adapt,
            specialize,
            install,
            run,
            device,
            adapters,
            ipc_allow,
            touch,
            touch_features,
            telemetry,
            parity_report,
            passport: passport_dir,
            registry: passport_registry,
        } => Toolchain::discover().and_then(|tc| {
            let input_for_passport = input.clone();
            let report = build_apk(
                &tc,
                &BuildOptions {
                    input,
                    output,
                    package_id: package,
                    app_name: name,
                    runtime_so,
                    mobile_adapt: !no_mobile_adapt,
                    specialize,
                    install,
                    run,
                    device,
                    adapters,
                    ipc_allow,
                    touch: touch::Features::parse(touch, touch_features.as_deref())?,
                    telemetry,
                    signing_keystore: None,
                    parity_report,
                },
            )?;
            println!("Built Android APK successfully!");
            println!("  Package ID   : {}", report.package_id);
            println!("  App Title    : {}", report.manifest.window_title);
            println!(
                "  Coverage     : {}% ({:?}, capabilities: [{}])",
                report.manifest.compatibility.dependency_coverage_pct,
                report.manifest.compatibility.startup_viability,
                report.manifest.compatibility.active_capabilities.join(", ")
            );
            if let Some(ref feats) = report.specialized_features {
                println!(
                    "  Specialized  : --no-default-features --features [{}]",
                    feats.join(",")
                );
            }
            if !report.adapters.is_empty() {
                println!(
                    "  Adapters     : {} approved repair adapter(s) [{}]",
                    report.adapters.len(),
                    report.adapters.join(", ")
                );
            }
            if let Some(parity) = report.parity {
                println!("  Parity       : {parity}");
            }
            println!("  Output APK   : {}", report.output_apk.display());
            println!(
                "  APK Size     : {} (Rust runtime .so: {})",
                fmt_bytes(report.apk_bytes),
                fmt_bytes(report.runtime_so_bytes)
            );
            println!("  Build Time   : {} ms (zero-Gradle)", report.elapsed_ms);
            if let Some(out_dir) = passport_dir {
                fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
                let key_opt = if passport_registry.is_none() {
                    // Never place a private key next to the artifacts being shared.
                    let dev_key = convert::dev_passport_key()?;
                    println!("  Passport key : {} (local development key; use --registry for a managed identity)", dev_key.display());
                    Some(dev_key)
                } else {
                    None
                };
                passport::cmd_generate(&passport::GenerateOptions {
                    apk: report.output_apk.clone(),
                    output_dir: out_dir,
                    input: Some(input_for_passport),
                    registry: passport_registry,
                    key: key_opt,
                    evidence: vec![],
                })?;
            }
            Ok(())
        }),
    };

    if let Err(err) = res {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}
