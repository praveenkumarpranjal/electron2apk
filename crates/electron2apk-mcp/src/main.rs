use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_REQUEST: u64 = 64 * 1024;
const MAX_OUTPUT: usize = 256 * 1024;
const LOG_TAGS: &[&str] = &["Electron2Apk", "Electron2ApkRt", "E2aInspector"];

fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({"name": name, "description": description, "inputSchema": {
        "type": "object", "properties": properties, "required": required, "additionalProperties": false
    }})
}

fn tools() -> Vec<Value> {
    let path = json!({"type": "string"});
    let confirm = json!({"type": "boolean", "const": true});
    vec![
        tool("scan_app", "Return the app's API and IPC inventory.", json!({"input": path}), &["input"]),
        tool("autopsy_report", "Generate an autopsy report in the workspace.", json!({"input": path, "output": path, "format": {"enum": ["json", "html", "text"]}}), &["input", "output", "format"]),
        tool("build_apk", "Compile and verify a signed APK.", json!({"input": path, "output": path, "confirm": confirm}), &["input", "output", "confirm"]),
        tool("run_parity", "Generate and compare seeded parity cases.", json!({"seed": {"type": "integer", "minimum": 0}, "cases": {"type": "integer", "minimum": 1, "maximum": 512}}), &["seed", "cases"]),
        tool("read_logcat", "Read redacted project diagnostics from ADB.", json!({"filter": {"type": "string", "maxLength": 128}, "lines": {"type": "integer", "minimum": 1, "maximum": 200}, "since": {"type": "string", "description": "ADB logcat timestamp MM-DD hh:mm:ss.mmm"}}), &[]),
        tool("list_gaps", "List gap module and symbol names without argument samples.", json!({"input": path}), &["input"]),
        tool("install_apk", "Install a workspace APK on the connected Android device.", json!({"input": path, "confirm": confirm}), &["input", "confirm"]),
        tool("registry_search", "Search a Lazarus Registry inside the workspace by module name or API signature.", json!({"registry": path, "query": {"type": "string", "maxLength": 128}}), &["registry", "query"]),
        tool("registry_verify", "Verify a registry entry (id or id@version): signature, source hash, policy gate, constraints, revocation. Read-only.", json!({"registry": path, "target": {"type": "string", "maxLength": 128}}), &["registry", "target"]),
        tool("passport_verify", "Verify a TrustDNA passport against an APK. Trust comes only from the supplied registry; untrusted signers are never waived.", json!({"apk": path, "passport": path, "registry": path}), &["apk", "passport"]),
    ]
}

/// A short token made only of characters that are safe as one CLI argument. Rejects a leading
/// `-` so a value can never be read as a flag.
fn safe_token(value: &str) -> Result<&str, String> {
    let ok = !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('-')
        && value.chars().all(|c| c.is_ascii_alphanumeric() || "@._+/: -".contains(c) && c != '\\');
    if ok { Ok(value) } else { Err("Value must be 1-128 characters of letters, digits and @._+/: and not start with '-'".into()) }
}

struct Workspace(PathBuf);

impl Workspace {
    fn existing(&self, raw: &str) -> Result<PathBuf, String> {
        let path = self.0.join(raw).canonicalize().map_err(|e| e.to_string())?;
        if !path.starts_with(&self.0) {
            return Err("Path is outside the workspace".into());
        }
        Ok(path)
    }

    fn output(&self, raw: &str) -> Result<PathBuf, String> {
        let requested = self.0.join(raw);
        let relative = requested.strip_prefix(&self.0).map_err(|_| "Path is outside the workspace")?;
        if relative.components().any(|part| !matches!(part, Component::Normal(_))) {
            return Err("Output must be a workspace path without traversal".into());
        }
        let top = relative.components().next().ok_or("Output path is missing")?;
        if top.as_os_str() != "dist" {
            return Err("Generated output must be under dist/".into());
        }
        let mut parent = requested.parent().ok_or("Output must have a parent")?;
        while !parent.exists() {
            parent = parent.parent().ok_or("Output parent does not resolve")?;
        }
        if !parent.canonicalize().map_err(|e| e.to_string())?.starts_with(&self.0) {
            return Err("Output parent is outside the workspace".into());
        }
        let dist = self.0.join("dist");
        if dist.exists() && dist.canonicalize().map_err(|e| e.to_string())? != dist {
            return Err("dist/ must resolve to itself".into());
        }
        if requested.symlink_metadata().is_ok() {
            let actual = self.existing(raw)?;
            if !actual.starts_with(&dist) {
                return Err("Output resolves outside dist/".into());
            }
            return Ok(actual);
        }
        Ok(requested)
    }

    fn cli(&self) -> Result<PathBuf, String> {
        let name = format!("electron2apk{}", std::env::consts::EXE_SUFFIX);
        for profile in ["debug", "release"] {
            let path = format!("target/{profile}/{name}");
            if let Ok(file) = self.existing(&path) {
                if file.is_file() {
                    return Ok(file);
                }
            }
        }
        Err("Build the workspace CLI with cargo build -p electron2apk-cli".into())
    }

    fn call(&self, name: &str, args: &Value) -> Result<String, String> {
        let required = |key: &str| {
            args.get(key).and_then(Value::as_str).filter(|value| !value.is_empty())
                .ok_or_else(|| format!("Missing or invalid {key}"))
        };
        let confirm = || {
            (args["confirm"] == true).then_some(()).ok_or("This operation requires confirm: true")
        };
        let mut cmd;
        let mut timeout = Duration::from_secs(60);
        match name {
            "scan_app" => {
                cmd = Command::new(self.cli()?);
                cmd.arg("autopsy").arg(self.existing(required("input")?)?).args(["--format", "json"]);
            }
            "autopsy_report" => {
                let format = required("format")?;
                if !["json", "html", "text"].contains(&format) {
                    return Err("Unsupported report format".into());
                }
                let output = self.output(required("output")?)?;
                cmd = Command::new(self.cli()?);
                cmd.arg("autopsy").arg(self.existing(required("input")?)?)
                    .args(["--format", format, "--output"]).arg(&output);
                run(&mut cmd, &self.0, timeout)?;
                return Ok(output.strip_prefix(&self.0).unwrap_or(&output).display().to_string());
            }
            "build_apk" => {
                confirm()?;
                let output = self.output(required("output")?)?;
                if output.extension().and_then(|ext| ext.to_str()) != Some("apk") {
                    return Err("Build output must end in .apk".into());
                }
                timeout = Duration::from_secs(600);
                cmd = Command::new(self.cli()?);
                cmd.arg("build").arg(self.existing(required("input")?)?).arg("--output").arg(output);
            }
            "install_apk" => {
                confirm()?;
                let input = self.existing(required("input")?)?;
                if !input.is_file() || input.extension().and_then(|ext| ext.to_str()) != Some("apk") {
                    return Err("Install requires a workspace APK file".into());
                }
                cmd = Command::new(adb());
                cmd.args(["install", "-r"]).arg(input);
            }
            "run_parity" => {
                let seed = args["seed"].as_u64().ok_or("seed must be a nonnegative integer")?;
                let cases = args["cases"].as_u64().filter(|n| (1..=512).contains(n))
                    .ok_or("cases must be an integer from 1 through 512")?;
                let output = self.output("dist/parity")?;
                timeout = Duration::from_secs(600);
                cmd = Command::new(self.cli()?);
                cmd.args(["parity", "--seed", &seed.to_string(), "--cases", &cases.to_string(), "--output"])
                    .arg(output);
            }
            "list_gaps" => {
                let input = self.existing(required("input")?)?;
                let mut bytes = Vec::new();
                File::open(input).map_err(|e| e.to_string())?.take(MAX_OUTPUT as u64 + 1)
                    .read_to_end(&mut bytes).map_err(|e| e.to_string())?;
                if bytes.len() > MAX_OUTPUT {
                    return Err("Gap report exceeds output limit".into());
                }
                let input: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                let gaps = input["gaps"].as_array().ok_or("Expected an electron2apk gap report")?;
                let result: Vec<Value> = gaps.iter().take(200).map(|gap| json!({
                    "module": symbol(&gap["module"]), "symbol": symbol(&gap["symbol"])
                })).collect();
                return Ok(json!({"gaps":result, "total":gaps.len()}).to_string());
            }
            "read_logcat" => {
                let lines = args["lines"].as_u64().unwrap_or(50).clamp(1, 200) as usize;
                let filter = args["filter"].as_str().unwrap_or("");
                if filter.len() > 128 {
                    return Err("Log filter is too long".into());
                }
                cmd = Command::new(adb());
                cmd.args(["logcat", "-d", "-v", "brief"]);
                if let Some(since) = args["since"].as_str() {
                    if since.len() != 18 || !since.chars().all(|c| c.is_ascii_digit() || "- :.".contains(c)) {
                        return Err("Use an ADB timestamp in MM-DD hh:mm:ss.mmm format".into());
                    }
                    cmd.args(["-T", since]);
                } else {
                    cmd.args(["-t", &lines.to_string()]);
                }
                cmd.args(["-s", "Electron2Apk:V", "Electron2ApkRt:V", "E2aInspector:V"]);
                let raw = run(&mut cmd, &self.0, Duration::from_secs(15))?;
                return Ok(select_logcat(&raw, filter, lines).join("\n"));
            }
            "registry_search" | "registry_verify" => {
                let registry = self.existing(required("registry")?)?;
                if !registry.join("registry.json").is_file() {
                    return Err("Not a Lazarus Registry (registry.json missing)".into());
                }
                cmd = Command::new(self.cli()?);
                cmd.arg("registry").arg("--root").arg(&registry);
                if name == "registry_search" {
                    cmd.arg("search").arg(safe_token(required("query")?)?);
                } else {
                    // No --quarantine: this tool never changes the registry.
                    cmd.arg("verify").arg(safe_token(required("target")?)?);
                }
                return run_report(&mut cmd, &self.0, timeout);
            }
            "passport_verify" => {
                let apk = self.existing(required("apk")?)?;
                if !apk.is_file() {
                    return Err("apk must be a workspace file".into());
                }
                let passport = self.existing(required("passport")?)?;
                if !passport.is_file() {
                    return Err("passport must be a workspace file".into());
                }
                cmd = Command::new(self.cli()?);
                cmd.arg("passport").arg("verify").arg(&apk).arg(&passport);
                if let Some(raw) = args.get("registry").and_then(Value::as_str) {
                    let registry = self.existing(raw)?;
                    if !registry.join("registry.json").is_file() {
                        return Err("Not a Lazarus Registry (registry.json missing)".into());
                    }
                    cmd.arg("--registry").arg(registry);
                }
                timeout = Duration::from_secs(120);
                return run_report(&mut cmd, &self.0, timeout);
            }
            _ => return Err("Unknown tool".into()),
        }
        run(&mut cmd, &self.0, timeout)
    }
}

fn adb() -> PathBuf {
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(root) = std::env::var_os(var) {
            let path = PathBuf::from(root).join("platform-tools")
                .join(format!("adb{}", std::env::consts::EXE_SUFFIX));
            if path.is_file() {
                return path;
            }
        }
    }
    PathBuf::from("adb")
}

fn symbol(value: &Value) -> String {
    let text = value.as_str().unwrap_or_default();
    if text.len() <= 96 && text.chars().all(|c| c.is_ascii_alphanumeric() || "@._:/()-<> ".contains(c))
        && !text.contains("://") && !text.split(|c: char| !c.is_ascii_alphanumeric()).any(|part| part.len() > 32) {
        return text.to_owned();
    }
    "[redacted]".into()
}

/// The filter applies to the redacted record, never the raw line: matching raw text would let a
/// client recover redacted content one probe at a time.
fn select_logcat(raw: &str, filter: &str, lines: usize) -> Vec<String> {
    let mut records: Vec<_> = raw.lines().filter_map(redact_logcat)
        .filter(|record| record.contains(filter)).rev().take(lines).collect();
    records.reverse();
    records
}

fn redact_logcat(line: &str) -> Option<String> {
    let (header, details) = line.split_once("):")?;
    let (_, tag) = header.split_once('/')?;
    let tag = tag.split('(').next()?.trim();
    if !LOG_TAGS.contains(&tag) {
        return None;
    }
    let kind = if details.contains("[CompatGapTrace]") {
        "compatibility gap recorded"
    } else if details.contains("main.js") && details.contains("error") {
        "main-process startup error"
    } else if details.contains("SAF") && details.contains("failed") {
        "SAF operation failed"
    } else if details.contains("WebMessageChannel bound") {
        "origin-bound WebMessageChannel attached"
    } else if details.contains("Asset extraction failed") {
        "asset extraction failed"
    } else if details.contains("Project process crash") {
        "project process crashed"
    } else {
        "project event"
    };
    Some(format!("{tag}: {kind}"))
}

fn capture(reader: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = reader;
        let mut captured = Vec::new();
        let mut chunk = [0; 8192];
        while let Ok(n) = reader.read(&mut chunk) {
            if n == 0 { break; }
            captured.extend_from_slice(&chunk[..n.min(MAX_OUTPUT.saturating_sub(captured.len()))]);
        }
        let _ = send.send(captured);
    });
    receive
}

fn run_inner(cmd: &mut Command, root: &Path, timeout: Duration) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), String> {
    let mut child = cmd.current_dir(root).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| format!("Could not start tool: {e}"))?;
    let stdout = capture(child.stdout.take().ok_or("No stdout pipe")?);
    let stderr = capture(child.stderr.take().ok_or("No stderr pipe")?);
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? { break status; }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Tool deadline exceeded".into());
        }
        thread::sleep(Duration::from_millis(20));
    };
    let out = stdout.recv_timeout(Duration::from_millis(500)).unwrap_or_default();
    let err = stderr.recv_timeout(Duration::from_millis(500)).unwrap_or_default();
    Ok((status, out, err))
}

/// For read-only verification commands: stdout is the report, so return it on success AND on
/// failure (as the error text). The workspace path is replaced in both cases.
fn run_report(cmd: &mut Command, root: &Path, timeout: Duration) -> Result<String, String> {
    let (status, out, err) = run_inner(cmd, root, timeout)?;
    let shown = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace(&root.to_string_lossy().to_string(), "<workspace>");
    if status.success() {
        return Ok(shown(&out));
    }
    let mut text = shown(&out);
    if text.trim().is_empty() {
        text = shown(&err).lines().filter(|l| l.contains("rror")).take(4).collect::<Vec<_>>().join("\n");
    }
    Err(format!("verification failed ({status})\n{}", text.chars().take(4096).collect::<String>()))
}

fn run(cmd: &mut Command, root: &Path, timeout: Duration) -> Result<String, String> {
    let (status, out, err) = run_inner(cmd, root, timeout)?;
    if status.success() {
        return String::from_utf8(out).map_err(|e| e.to_string());
    }
    let error = String::from_utf8_lossy(&err);
    let stages = ["cargo build", "aapt2 compile", "aapt2 link", "javac", "d8", "zipalign", "apksigner", "adb install"];
    let stage = stages.iter().find(|stage| error.contains(**stage)).copied().unwrap_or("tool");
    let detail = error.lines().filter(|line| line.contains("error[") || line.contains("error:"))
        .filter(|line| !line.contains("://") && !line.contains("password") && !line.contains("token"))
        .take(8).map(|line| line.replace(&root.to_string_lossy().to_string(), "<workspace>")).collect::<Vec<_>>().join("\n");
    Err(format!("{stage} failed ({status})\n{}", detail.chars().take(2048).collect::<String>()))
}

fn respond(workspace: &Workspace, request: &Value) -> Option<Value> {
    let id = request.get("id")?.clone();
    let params = &request["params"];
    let result = match request["method"].as_str() {
        Some("initialize") => json!({"protocolVersion": params["protocolVersion"].as_str().unwrap_or("2024-11-05"),
            "serverInfo":{"name":"electron2apk","version":env!("CARGO_PKG_VERSION")}, "capabilities":{"tools":{}}}),
        Some("ping") => json!({}),
        Some("tools/list") => json!({"tools":tools()}),
        Some("tools/call") => {
            let name = params["name"].as_str().unwrap_or_default();
            let (text, failed) = match workspace.call(name, &params["arguments"]) {
                Ok(text) => (text, false),
                Err(reason) => (reason, true),
            };
            json!({"content":[{"type":"text","text":text}],"isError":failed})
        }
        _ => return Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}})),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::current_dir()?.canonicalize()?;
    if !root.join("crates/electron2apk-cli/Cargo.toml").is_file() {
        return Err("Start the MCP server in the electron2apk workspace".into());
    }
    let workspace = Workspace(root);
    let mut input = BufReader::new(io::stdin().lock());
    let mut output = io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        let size = input.by_ref().take(MAX_REQUEST + 1).read_until(b'\n', &mut line)?;
        if size == 0 { break; }
        let response = if size as u64 > MAX_REQUEST {
            Some(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Request exceeds input limit"}}))
        } else {
            match serde_json::from_slice(&line) {
                Ok(request) => respond(&workspace, &request),
                Err(_) => Some(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Invalid JSON"}})),
            }
        };
        if let Some(response) = response {
            writeln!(output, "{response}")?;
            output.flush()?;
        }
        if size as u64 > MAX_REQUEST { break; }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logcat_filter_cannot_probe_redacted_text() {
        let raw = "E/Electron2ApkRt( 8141): main.js error: Error: api_key=sk-12345\n\
                   I/Electron2Apk( 8141): WebMessageChannel bound exclusively to origin https://appassets.electron2apk.local\n\
                   I/OtherApp( 9000): main.js error: sk-12345\n";
        // Probing for text that only exists in the hidden part of a line must reveal nothing.
        for probe in ["sk-12345", "api_key", "sk-1", "appassets"] {
            assert!(select_logcat(raw, probe, 50).is_empty(), "probe {probe:?} matched redacted text");
        }
        assert_eq!(select_logcat(raw, "startup error", 50), ["Electron2ApkRt: main-process startup error"]);
        assert_eq!(select_logcat(raw, "", 50).len(), 2, "foreign tags stay excluded");
        assert_eq!(select_logcat(raw, "", 1), ["Electron2Apk: origin-bound WebMessageChannel attached"]);
    }

    #[test]
    fn safe_token_blocks_flags_and_path_tricks() {
        for ok in ["desktop-prefs", "desktop-prefs@1.0.0", "@scope/pkg", "read(\"x\")".replace(['(', ')', '"'], "").as_str()] {
            assert!(safe_token(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-x", "--quarantine", "a\\b", "a;b", "a|b", "a$b", "a`b", "a\nb", "x\0y"] {
            assert!(safe_token(bad).is_err(), "{bad:?}");
        }
        assert!(safe_token(&"a".repeat(129)).is_err());
    }

    #[test]
    fn verification_tools_are_read_only_and_closed_schemas() {
        let all = tools();
        for name in ["registry_search", "registry_verify", "passport_verify"] {
            let t = all.iter().find(|t| t["name"] == name).unwrap_or_else(|| panic!("{name} missing"));
            assert_eq!(t["inputSchema"]["additionalProperties"], false, "{name}");
            assert!(t["inputSchema"]["properties"].get("confirm").is_none(), "{name} must not need confirm: it changes nothing");
            assert!(t["inputSchema"]["properties"].get("allow_untrusted").is_none(), "{name} must not waive trust");
        }
        for name in ["build_apk", "install_apk"] {
            let t = all.iter().find(|t| t["name"] == name).unwrap();
            assert!(t["inputSchema"]["required"].to_string().contains("confirm"), "{name} still requires confirm");
        }
    }

    #[test]
    fn workspace_rejects_paths_outside_the_root() {
        let root = std::env::temp_dir().join(format!("e2a-mcp-test-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let ws = Workspace(root.clone());
        assert!(ws.existing("..").is_err());
        assert!(ws.existing("../../etc").is_err());
        assert!(ws.call("registry_search", &json!({"registry": "..", "query": "x"})).is_err());
        assert!(ws.call("passport_verify", &json!({"apk": "..", "passport": ".."})).is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}