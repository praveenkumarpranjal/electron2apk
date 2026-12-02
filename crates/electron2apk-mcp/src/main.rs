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
    ]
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
                let mut records: Vec<_> = raw.lines().filter(|line| line.contains(filter))
                    .filter_map(redact_logcat).rev().take(lines).collect();
                records.reverse();
                return Ok(records.join("\n"));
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

fn run(cmd: &mut Command, root: &Path, timeout: Duration) -> Result<String, String> {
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
