//! xtrax native driver: `xtrax info` and `xtrax scan <jar>`.
//!
//! Every invocation emits exactly one JSON document on stdout. Exit 0 means the
//! stage returned a payload; exit 1 carries `{stage, error}`.

mod classfile;
mod fingerprint;
mod sha256;
mod ui;
mod zip;

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn find_rules() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("xtrax/rules/fingerprint.json"));
        candidates.push(cwd.join("rules/fingerprint.json"));
        candidates.push(cwd.join("../xtrax/rules/fingerprint.json"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("rules/fingerprint.json"));
            candidates.push(dir.join("../../../rules/fingerprint.json"));
            candidates.push(dir.join("../../../../xtrax/rules/fingerprint.json"));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn cmd_info() -> Value {
    let root = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    json!({
        "stage": "info",
        "binary": "xtrax-rs",
        "version": VERSION,
        "root": root,
        "commands": ["info", "scan", "ui"],
        "native": true
    })
}

fn cmd_scan(jar_arg: &str) -> Result<Value, String> {
    let jar = Path::new(jar_arg);
    if !jar.is_file() {
        return Err(format!("jar not found: {}", jar.display()));
    }
    let rules_path = find_rules().ok_or_else(|| "rules/fingerprint.json not found".to_string())?;
    let raw = std::fs::read(&rules_path)
        .map_err(|e| format!("cannot read rules {}: {e}", rules_path.display()))?;
    let rules: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("rules are not JSON: {e}"))?;
    fingerprint::scan(jar, &rules)
}

fn emit(payload: &Value) {
    emit_to(payload, &None);
}

/// Audit XT-18: when `--out PATH` is given, the same JSON is also written
/// there (parent dirs created). A write failure is reported on stderr but
/// never replaces the stdout payload.
fn emit_to(payload: &Value, out_path: &Option<PathBuf>) {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".into());
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{text}");
    drop(out);
    if let Some(path) = out_path {
        let write = (|| -> Result<(), String> {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                }
            }
            std::fs::write(path, format!("{text}\n"))
                .map_err(|e| format!("cannot write {}: {e}", path.display()))
        })();
        if let Err(e) = write {
            eprintln!("[xtrax] --out failed: {e}");
        }
    }
}

static OUT_PATH: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();

fn fail(stage: &str, message: &str) -> ExitCode {
    let out_path = OUT_PATH.get().cloned().unwrap_or(None);
    emit_to(&json!({"stage": stage, "error": message}), &out_path);
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut positional: Vec<&str> = Vec::new();
    let mut ui_port: u16 = 8765;
    let mut ui_port_error: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut out_error: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                emit(&json!({"stage": "version", "version": VERSION}));
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                emit(&json!({
                    "stage": "help",
                    "usage": "xtrax [--out PATH] <info|scan JAR|ui [--port N]>",
                    "commands": ["info", "scan", "ui"]
                }));
                return ExitCode::SUCCESS;
            }
            "--port" => {
                match args.get(i + 1) {
                    Some(value) => match value.parse::<u16>() {
                        Ok(parsed) => ui_port = parsed,
                        Err(_) => {
                            ui_port_error =
                                Some(format!("--port expects a port number, got: {value}"));
                        }
                    },
                    None => {
                        ui_port_error = Some("--port expects a port number".to_string());
                    }
                }
                i += 2;
            }
            "--out" => {
                // Audit XT-18: capture the path instead of discarding it;
                // a missing value is a structured usage error, not silence.
                match args.get(i + 1) {
                    Some(value) => {
                        out_path = Some(PathBuf::from(value));
                    }
                    None => {
                        out_error = Some("--out expects a path".to_string());
                    }
                }
                i += 2;
            }
            other => {
                positional.push(other);
                i += 1;
            }
        }
    }
    let _ = OUT_PATH.set(out_path.clone());
    if let Some(message) = &out_error {
        return fail("cli", message);
    }
    let Some(command) = positional.first() else {
        return fail("cli", "usage: xtrax <info|scan JAR|ui [--port N]>");
    };
    match *command {
        "info" => {
            emit_to(&cmd_info(), &out_path);
            ExitCode::SUCCESS
        }
        "scan" => {
            let Some(jar) = positional.get(1) else {
                return fail("scan", "usage: xtrax scan <jar>");
            };
            match cmd_scan(jar) {
                Ok(payload) => {
                    emit_to(&payload, &out_path);
                    ExitCode::SUCCESS
                }
                Err(message) => fail("scan", &message),
            }
        }
        "ui" => {
            if let Some(message) = &ui_port_error {
                return fail("ui", message);
            }
            match ui::serve(ui_port, find_rules) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail("ui", &e.to_string()),
            }
        }
        other => fail("cli", &format!("unknown command: {other}")),
    }
}
