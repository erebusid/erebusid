//! The IPC bridge between the static UI and the `erebusid-cli` library.
//!
//! Commands exposed to the window:
//!
//! * [`describe`] — the **live** clap command tree of the CLI, serialized to
//!   JSON (names, help texts, required flags, value names, possible values).
//!   The UI renders its forms from this metadata, so the interface stays in
//!   perfect sync with the CLI without any hand-written duplication.
//! * [`execute`] — build the argv the user would have typed, parse it with
//!   the CLI's own [`Cli`] parser, and run the same [`dispatch`]. Returns a
//!   uniform `{ ok, exit_code, duration_ms, argv, sha256, value | error |
//!   help_text }` object. Runs on a blocking thread: a long cryptographic
//!   command can never freeze the window.
//! * [`run_batch`] — run a SEQUENCE of commands in one call (guided
//!   playbooks): each step goes through the same parse → dispatch path,
//!   results are collected per step, and the run can stop at the first
//!   failure or continue. Every step is real execution — nothing is
//!   replayed or simulated.
//! * [`app_version`] — GUI/CLI versions and the compiled feature set, for
//!   the dashboard badges.
//! * [`validate_key_file`] — check a master-key *path* (exists, is a file,
//!   holds 64 hex characters) WITHOUT ever returning the key material.
//! * [`file_info`] — inspect a file the user selected: size, SHA-256, and
//!   (opt-in) a small byte preview. The preview is REFUSED for any file
//!   whose whole content is 64 hex characters — the shape of a master-key
//!   file — so key material can never cross the IPC boundary by accident.
//! * [`write_text_file`] — write text the user asked to save (a report, or
//!   a single vouch request extracted from a bundle so the attestor side
//!   can run `vouch vouch --request`). Refuses to overwrite an existing
//!   key-shaped file.
//! * [`read_json_file`] — read the JSON subtree at a pointer (`/requests/0`)
//!   of a file the user chose. Key-shaped files are refused outright, so
//!   the pointer can never exfiltrate key material (§10.4).
//! * [`pick_file`]/[`pick_files`]/[`pick_folder`]/[`save_file`] — native
//!   dialogs (tauri-plugin-dialog). The app never reads or writes a file
//!   the user did not explicitly choose.
//! * [`classify_error_kind`] — machine-readable error taxonomy, exposed
//!   indirectly: `execute` embeds the variant name in `error_kind`.

use std::path::PathBuf;
use std::time::Instant;

use clap::CommandFactory;
// `Parser` brings `try_parse_from` in scope — the GUI runs the CLI's own
// parser (a latent compile bug in v1: CI had not compiled the GUI yet).
use clap::Parser;
use erebusid_cli::commands::Ctx;
use erebusid_cli::{classify, dispatch, Cli, ProcessExitCode};
use erebusid_core::error::ErebusIdError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

// ===========================================================================
// shared helpers
// ===========================================================================

/// A master-key-shaped file: its ENTIRE content is exactly 64 hexadecimal
/// characters. This is the shape `init --key-file` writes and every command
/// reads via `--key-file`. Used to keep key material out of previews and
/// away from accidental overwrites.
fn is_key_shaped(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let t = text.trim();
    t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit())
}

/// SHA-256 over the canonical JSON rendering of a result value (the same
/// digest family the release `SHA256SUMS` uses). Lower-case hex.
fn sha256_hex(canonical: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let out = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in out {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

// ===========================================================================
// describe — clap introspection
// ===========================================================================

fn styled(opt: Option<&clap::builder::StyledStr>) -> Option<String> {
    opt.map(|s| s.to_string())
}

fn arg_json(arg: &clap::Arg) -> Value {
    let takes_value = arg.get_value_names().is_some();
    json!({
        // Stable identifier — the UI keys form controls on it.
        "id": arg.get_id().as_str(),
        "long": arg.get_long(),
        "short": arg.get_short().map(|c| c.to_string()),
        "help": styled(arg.get_long_help()).or_else(|| styled(arg.get_help())),
        "required": arg.is_required_set(),
        // Positional = neither a --long nor a -short flag.
        "positional": arg.get_long().is_none() && arg.get_short().is_none(),
        "takes_value": takes_value,
        "value_name": arg.get_value_names().and_then(|v| v.first()).map(|v| v.to_string()),
        // Global args (--json, --key-file) are handled by the UI's global
        // bar, not repeated inside each command form.
        "global": arg.is_global_set(),
        "default": arg.get_default_values().iter().map(|v| v.to_string_lossy().to_string()).next(),
        "possible": arg.get_possible_values().iter().map(|pv| pv.get_name().to_string()).collect::<Vec<_>>(),
        // Repeated value args (e.g. `--attestor`, `--attestation`) declare
        // `num_args = 1..`; the UI renders them as multi-value fields.
        // (ValueRange has no is_multiple(); max_values() > 1 is the check.)
        "multi": arg.get_num_args().map(|vr| vr.max_values() > 1).unwrap_or(false),
    })
}

fn describe_cmd(cmd: &clap::Command, path: &[String]) -> Value {
    let args: Vec<Value> = cmd
        .get_arguments()
        .filter(|a| {
            let id = a.get_id().as_str();
            // clap injects its own help/version flags; the UI renders its own.
            id != "help" && id != "version"
        })
        .map(arg_json)
        .collect();

    let subcommands: Vec<Value> = cmd
        .get_subcommands()
        .filter(|sc| sc.get_name() != "help")
        .map(|sc| {
            let mut child = path.to_vec();
            child.push(sc.get_name().to_string());
            describe_cmd(sc, &child)
        })
        .collect();

    json!({
        "name": cmd.get_name(),
        "about": styled(cmd.get_about()),
        "long_about": styled(cmd.get_long_about()),
        "path": path,
        "subcommand_required": cmd.is_subcommand_required_set(),
        "args": args,
        "subcommands": subcommands,
    })
}

/// The full, live command tree of the embedded CLI.
#[tauri::command]
pub fn describe() -> Value {
    describe_cmd(&Cli::command(), &[])
}

// ===========================================================================
// execute — the same parse → dispatch path as the terminal binary
// ===========================================================================

/// Machine-readable error taxonomy (the variant name of [`ErebusIdError`]).
fn error_kind(err: &ErebusIdError) -> &'static str {
    match err {
        ErebusIdError::Usage(_) => "Usage",
        ErebusIdError::KeyError(_) => "KeyError",
        ErebusIdError::ProofFailure(_) => "ProofFailure",
        ErebusIdError::NullifierSeen => "NullifierSeen",
        ErebusIdError::WeightBelowThreshold => "WeightBelowThreshold",
        ErebusIdError::RegistryFull => "RegistryFull",
        ErebusIdError::Network(_) => "Network",
        ErebusIdError::Internal(_) => "Internal",
        ErebusIdError::PqEnvelopeUnavailable => "PqEnvelopeUnavailable",
        ErebusIdError::CircuitUnavailable => "CircuitUnavailable",
        ErebusIdError::PqSnarkUnavailable => "PqSnarkUnavailable",
    }
}

/// Run one CLI command in-process on a blocking thread.
fn run_one(argv: &[String], key_file: Option<&str>) -> Value {
    let started = Instant::now();
    let mut full = vec!["erebusid-cli".to_string()];
    full.extend(argv.iter().cloned());

    let result = match Cli::try_parse_from(&full) {
        Err(e) => {
            use clap::error::ErrorKind;
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                json!({
                    "ok": true,
                    "exit_code": ProcessExitCode::Success.as_i32(),
                    "help_text": e.to_string(),
                })
            } else {
                json!({
                    "ok": false,
                    "exit_code": ProcessExitCode::Usage.as_i32(),
                    "error": e.to_string(),
                    "error_kind": "Usage",
                })
            }
        }
        Ok(cli) => {
            let ctx = Ctx {
                json: true,
                key_file: key_file.map(PathBuf::from),
            };
            match dispatch(&cli, &ctx) {
                Ok(value) => {
                    // Fingerprint the canonical result so the UI can display
                    // and archive an integrity hash of every real output.
                    let canonical = serde_json::to_string(&value).unwrap_or_else(|_| String::new());
                    json!({
                        "ok": true,
                        "exit_code": ProcessExitCode::Success.as_i32(),
                        "value": value,
                        "sha256": sha256_hex(&canonical),
                    })
                }
                Err(err) => json!({
                    "ok": false,
                    "exit_code": classify(&err).as_i32(),
                    "error": err.to_string(),
                    "error_kind": error_kind(&err),
                }),
            }
        }
    };

    // Enrich every outcome with the elapsed time and the exact argv, then
    // hand one uniform envelope back to the UI.
    let mut envelope = result;
    envelope["duration_ms"] = json!(started.elapsed().as_millis() as u64);
    envelope["argv"] = json!(full);
    envelope
}

/// Run a CLI command in-process, off the UI thread.
///
/// `argv` holds the subcommand path and its arguments (WITHOUT the program
/// name — the bridge prepends `erebusid-cli`). `key_file` is the *path* of
/// the master-key file (§10.4: the key itself never crosses this boundary).
#[tauri::command]
pub async fn execute(argv: Vec<String>, key_file: Option<String>) -> Value {
    let handle = tauri::async_runtime::spawn_blocking(move || run_one(&argv, key_file.as_deref()));
    match handle.await {
        Ok(envelope) => envelope,
        Err(e) => json!({
            "ok": false,
            "exit_code": ProcessExitCode::Internal.as_i32(),
            "error": format!("worker thread failed: {e}"),
            "error_kind": "Internal",
        }),
    }
}

// ===========================================================================
// run_batch — guided multi-step playbooks, one real execution per step
// ===========================================================================

/// One step of a batch run: an optional display label and the argv to run.
#[derive(Debug, Serialize, Deserialize)]
pub struct BatchStep {
    /// Human-readable label shown in the playbook report.
    pub label: Option<String>,
    /// Subcommand path + arguments (WITHOUT the program name).
    pub argv: Vec<String>,
}

/// Run a sequence of CLI commands in one call.
///
/// Every step goes through the SAME `Cli` parser and [`dispatch`] as a
/// single `execute` — a batch is orchestration, never a shortcut around the
/// contract. With `stop_on_error` (recommended), the first failing step
/// aborts the run; the collected results so far are still returned so the
/// UI can show exactly where the workflow stopped.
#[tauri::command]
pub async fn run_batch(
    steps: Vec<BatchStep>,
    key_file: Option<String>,
    stop_on_error: Option<bool>,
) -> Value {
    let stop_on_error = stop_on_error.unwrap_or(true);
    let handle = tauri::async_runtime::spawn_blocking(move || {
        let started = Instant::now();
        let mut results = Vec::new();
        let mut all_ok = true;

        for (i, step) in steps.iter().enumerate() {
            let mut envelope = run_one(&step.argv, key_file.as_deref());
            envelope["label"] = json!(step
                .label
                .clone()
                .unwrap_or_else(|| { format!("step {} — {}", i + 1, step.argv.join(" ")) }));
            envelope["step"] = json!(i + 1);
            let ok = envelope["ok"].as_bool().unwrap_or(false);
            all_ok &= ok;
            results.push(envelope);
            if !ok && stop_on_error {
                break;
            }
        }

        json!({
            "ok": all_ok,
            "stop_on_error": stop_on_error,
            "steps_run": results.len(),
            "steps_total": steps.len(),
            "total_ms": started.elapsed().as_millis() as u64,
            "results": results,
        })
    });
    match handle.await {
        Ok(report) => report,
        Err(e) => json!({
            "ok": false,
            "error": format!("batch worker thread failed: {e}"),
        }),
    }
}

// ===========================================================================
// app_version — versions and compiled features
// ===========================================================================

/// Versions and compiled features, shown on the dashboard.
#[tauri::command]
pub fn app_version() -> Value {
    let cli_version = Cli::command()
        .get_version()
        .unwrap_or("unknown")
        .to_string();
    json!({
        "gui": env!("CARGO_PKG_VERSION"),
        "cli": cli_version,
        "features": {
            "net": cfg!(feature = "net"),
            "hw": cfg!(feature = "hw"),
        },
    })
}

// ===========================================================================
// validate_key_file — path hygiene WITHOUT reading the key into the UI
// ===========================================================================

/// Validate a master-key file path (§10.4).
///
/// The file is read ONLY inside this function; the returned object carries
/// booleans and sizes — **never** any key material. The hex buffer is
/// [`Zeroizing`] so the copy is scrubbed when the check completes.
#[tauri::command]
pub async fn validate_key_file(path: String) -> Value {
    let handle = tauri::async_runtime::spawn_blocking(move || {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return json!({ "exists": false, "is_file": false, "size_bytes": 0, "looks_valid": false, "hint": "No key file given — commands that need the master key will fail unless EREBUSID_KEY is set." });
        }

        let p = PathBuf::from(trimmed);
        let meta = match std::fs::metadata(&p) {
            Ok(m) => m,
            Err(e) => {
                return json!({
                    "exists": false,
                    "is_file": false,
                    "size_bytes": 0,
                    "looks_valid": false,
                    "hint": format!("cannot stat {}: {e}", p.display()),
                })
            }
        };

        let is_file = meta.is_file();
        let size_bytes = meta.len();

        let looks_valid = if is_file {
            // Read, trim, and structurally check — 64 hex characters. The buffer
            // is zeroized on drop; nothing about its content leaves this function.
            match std::fs::read_to_string(&p) {
                Ok(raw) => {
                    let hex = Zeroizing::new(raw.trim().to_string());
                    let n = hex.len();
                    n == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())
                }
                Err(_) => false,
            }
        } else {
            false
        };

        json!({
            "exists": true,
            "is_file": is_file,
            "size_bytes": size_bytes,
            "looks_valid": looks_valid,
            "hint": if looks_valid {
                "OK: 64 hex characters (32 bytes).".to_string()
            } else {
                "Expected a text file with exactly 64 hex characters (32 bytes).".to_string()
            },
        })
    });
    match handle.await {
        Ok(report) => report,
        Err(e) => json!({
            "exists": false, "is_file": false, "size_bytes": 0,
            "looks_valid": false, "hint": format!("worker thread failed: {e}"),
        }),
    }
}

// ===========================================================================
// file_info — inspect a chosen file: size, SHA-256, opt-in preview
// ===========================================================================

/// Preview limit: at most 512 bytes are rendered in the UI.
const PREVIEW_MAX: usize = 512;

/// Inspect a file the user picked: existence, size, SHA-256 of the WHOLE
/// content, and — only when `preview` is true — the first bytes.
///
/// Privacy rule (§10.4 enforced even here): a file whose entire content is
/// exactly 64 hex characters has the shape of a master-key file. For those,
/// `looks_like_key` is reported and the preview is withheld, no matter what
/// the caller asked for. Key material never reaches the webview.
#[tauri::command]
pub async fn file_info(path: String, preview: Option<bool>) -> Value {
    let handle = tauri::async_runtime::spawn_blocking(move || {
        let p = PathBuf::from(path.trim());
        let meta = match std::fs::metadata(&p) {
            Ok(m) => m,
            Err(e) => {
                return json!({
                    "exists": false, "is_file": false, "size_bytes": 0,
                    "sha256": Value::Null, "looks_like_key": false,
                    "preview": Value::Null,
                    "hint": format!("cannot stat {}: {e}", p.display()),
                })
            }
        };
        let is_file = meta.is_file();
        if !is_file {
            return json!({
                "exists": true, "is_file": false, "size_bytes": meta.len(),
                "sha256": Value::Null, "looks_like_key": false,
                "preview": Value::Null, "hint": "not a regular file",
            });
        }
        let size_bytes = meta.len();

        // One pass: hash the whole file, keep at most PREVIEW_MAX bytes.
        let data = match std::fs::read(&p) {
            Ok(d) => d,
            Err(e) => {
                return json!({
                    "exists": true, "is_file": true, "size_bytes": size_bytes,
                    "sha256": Value::Null, "looks_like_key": false,
                    "preview": Value::Null,
                    "hint": format!("cannot read {}: {e}", p.display()),
                })
            }
        };

        let mut hasher = Sha256::new();
        hasher.update(&data);
        let digest: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        // Key-shaped check: only meaningful when the whole file could BE a
        // key (≤ 64 bytes + optional whitespace). Larger files are never key
        // files, so their preview is harmless.
        let key_shaped = data.len() <= 80 && is_key_shaped(&data);

        let preview_value = if preview.unwrap_or(false) && !key_shaped {
            let take = data.len().min(PREVIEW_MAX);
            let slice = &data[..take];
            let hex: String = slice.iter().map(|b| format!("{b:02x}")).collect();
            let text: String = String::from_utf8_lossy(slice)
                .chars()
                .map(|c| {
                    if c.is_control() && c != '\n' && c != '\t' {
                        '\u{FFFD}'
                    } else {
                        c
                    }
                })
                .collect();
            json!({
                "bytes_shown": take,
                "truncated": data.len() > take,
                "hex": hex,
                "text": text,
            })
        } else {
            Value::Null
        };

        json!({
            "exists": true,
            "is_file": true,
            "size_bytes": size_bytes,
            "sha256": digest,
            "looks_like_key": key_shaped,
            "preview": preview_value,
            "hint": if key_shaped {
                "master-key-shaped file: preview withheld (§10.4)".to_string()
            } else {
                String::new()
            },
        })
    });
    match handle.await {
        Ok(report) => report,
        Err(e) => json!({
            "exists": false, "is_file": false, "size_bytes": 0,
            "sha256": Value::Null, "looks_like_key": false, "preview": Value::Null,
            "hint": format!("worker thread failed: {e}"),
        }),
    }
}

// ===========================================================================
// write_text_file — save what the user asked to save
// ===========================================================================

/// Write a UTF-8 text file to a path the user chose (save dialog or a path
/// they typed). Used for reports and for materializing ONE vouch request
/// extracted from a candidate bundle (the attestor side needs a single
/// request file per `vouch vouch --request`).
///
/// Guards: the parent directory must already exist; an existing target that
/// is key-shaped (64 hex characters) is NEVER overwritten.
#[tauri::command]
pub async fn write_text_file(path: String, content: String) -> Value {
    let handle = tauri::async_runtime::spawn_blocking(move || {
        let p = PathBuf::from(path.trim());
        if p.as_os_str().is_empty() {
            return json!({ "written": false, "hint": "no path given" });
        }
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() && !parent.is_dir() {
                return json!({
                    "written": false,
                    "hint": format!("directory does not exist: {}", parent.display()),
                });
            }
        }
        if p.is_file() {
            // Refuse to clobber key material, whatever the caller intends.
            if let Ok(existing) = std::fs::read(&p) {
                if is_key_shaped(&existing) {
                    return json!({
                        "written": false,
                        "hint": "refusing to overwrite a master-key-shaped file (§10.4)",
                    });
                }
            }
        }
        match std::fs::write(&p, content.as_bytes()) {
            Ok(()) => json!({
                "written": true,
                "path": p.display().to_string(),
                "bytes": content.len(),
            }),
            Err(e) => json!({ "written": false, "hint": format!("write failed: {e}") }),
        }
    });
    match handle.await {
        Ok(report) => report,
        Err(e) => json!({ "written": false, "hint": format!("worker thread failed: {e}") }),
    }
}

// ===========================================================================
// read_json_file — extract a JSON subtree the user points at
// ===========================================================================

/// Read a JSON file and return the subtree at a JSON-pointer-style path
/// (`/requests/0`). Used by guided playbooks to materialize ONE vouch
/// request from a candidate bundle (the attestor side needs a single
/// request file per `vouch vouch --request`).
///
/// Privacy rule (§10.4): a file whose ENTIRE content is 64 hex characters
/// is key-shaped and is refused outright — the pointer can never become a
/// tool for exfiltrating key material across the IPC boundary.
#[tauri::command]
pub async fn read_json_file(path: String, pointer: Option<String>) -> Value {
    let handle = tauri::async_runtime::spawn_blocking(move || {
        let p = PathBuf::from(path.trim());
        let data = match std::fs::read(&p) {
            Ok(d) => d,
            Err(e) => {
                return json!({ "ok": false, "error_kind": "Usage",
                    "error": format!("cannot read {}: {e}", p.display()) })
            }
        };
        if is_key_shaped(&data) {
            return json!({ "ok": false, "error_kind": "KeyError",
                "error": "refusing to read a master-key-shaped file (§10.4)" });
        }
        let parsed: Value = match serde_json::from_slice(&data) {
            Ok(v) => v,
            Err(e) => {
                return json!({ "ok": false, "error_kind": "Usage",
                    "error": format!("not valid JSON: {e}") })
            }
        };

        // Resolve the pointer token by token ("/requests/0" → ["requests","0"]).
        let pointer = pointer.unwrap_or_default().trim().to_string();
        let mut node = &parsed;
        if pointer.len() > 1 {
            for token in pointer.split('/').skip(1) {
                let token = token.replace("~1", "/").replace("~0", "~");
                node = if let Some(arr) = node.as_array() {
                    match token.parse::<usize>() {
                        Ok(i) if i < arr.len() => &arr[i],
                        _ => {
                            return json!({ "ok": false, "error_kind": "Usage",
                                "error": format!("pointer {pointer:?}: index {token:?} out of range") })
                        }
                    }
                } else if let Some(obj) = node.as_object() {
                    match obj.get(&token) {
                        Some(v) => v,
                        None => {
                            return json!({ "ok": false, "error_kind": "Usage",
                                "error": format!("pointer {pointer:?}: no key {token:?}") })
                        }
                    }
                } else {
                    return json!({ "ok": false, "error_kind": "Usage",
                        "error": format!("pointer {pointer:?}: {token:?} descends into a scalar") });
                };
            }
        }

        json!({ "ok": true, "value": node })
    });
    match handle.await {
        Ok(report) => report,
        Err(e) => json!({ "ok": false, "error_kind": "Internal",
            "error": format!("worker thread failed: {e}") }),
    }
}

// ===========================================================================
// native dialogs — the user chooses, the app never guesses
// ===========================================================================

/// One file-type filter row for the native dialogs (name + extensions).
#[derive(Debug, Serialize, Deserialize)]
pub struct DialogFilter {
    /// Display name, e.g. `JSON`.
    pub name: String,
    /// Extensions WITHOUT the dot, e.g. `["json"]`.
    pub extensions: Vec<String>,
}

fn apply_filters<R: tauri::Runtime>(
    builder: tauri_plugin_dialog::FileDialogBuilder<R>,
    filters: Option<&Vec<DialogFilter>>,
) -> tauri_plugin_dialog::FileDialogBuilder<R> {
    let mut b = builder;
    if let Some(rows) = filters {
        for f in rows {
            let exts: Vec<&str> = f.extensions.iter().map(|s| s.as_str()).collect();
            b = b.add_filter(f.name.clone(), &exts);
        }
    }
    b
}

/// Open a native file picker and return the chosen path (or null).
#[tauri::command]
pub async fn pick_file(
    app: tauri::AppHandle,
    title: Option<String>,
    filters: Option<Vec<DialogFilter>>,
) -> Result<Option<String>, String> {
    let handle = tauri::async_runtime::spawn_blocking(move || {
        let mut b = app.dialog().file();
        if let Some(t) = title {
            b = b.set_title(t);
        }
        let b = apply_filters(b, filters.as_ref());
        Ok(b.blocking_pick_file().map(|p| p.to_string()))
    });
    handle
        .await
        .map_err(|e| format!("dialog worker failed: {e}"))
}

/// Open a native multi-file picker (e.g. several `--attestation` files).
#[tauri::command]
pub async fn pick_files(
    app: tauri::AppHandle,
    title: Option<String>,
    filters: Option<Vec<DialogFilter>>,
) -> Result<Option<Vec<String>>, String> {
    let handle = tauri::async_runtime::spawn_blocking(move || {
        let mut b = app.dialog().file();
        if let Some(t) = title {
            b = b.set_title(t);
        }
        let b = apply_filters(b, filters.as_ref());
        Ok(b.blocking_pick_files()
            .map(|list| list.iter().map(|p| p.to_string()).collect()))
    });
    handle
        .await
        .map_err(|e| format!("dialog worker failed: {e}"))
}

/// Open a native folder picker (e.g. an output directory).
#[tauri::command]
pub async fn pick_folder(
    app: tauri::AppHandle,
    title: Option<String>,
) -> Result<Option<String>, String> {
    let handle = tauri::async_runtime::spawn_blocking(move || {
        let mut b = app.dialog().file();
        if let Some(t) = title {
            b = b.set_title(t);
        }
        Ok(b.blocking_pick_folder().map(|p| p.to_string()))
    });
    handle
        .await
        .map_err(|e| format!("dialog worker failed: {e}"))
}

/// Open a native save dialog (report archives, exported bundles).
#[tauri::command]
pub async fn save_file(
    app: tauri::AppHandle,
    title: Option<String>,
    default_name: Option<String>,
    filters: Option<Vec<DialogFilter>>,
) -> Result<Option<String>, String> {
    let handle = tauri::async_runtime::spawn_blocking(move || {
        let mut b = app.dialog().file();
        if let Some(t) = title {
            b = b.set_title(t);
        }
        if let Some(n) = default_name {
            b = b.set_file_name(n);
        }
        let b = apply_filters(b, filters.as_ref());
        Ok(b.blocking_save_file().map(|p| p.to_string()))
    });
    handle
        .await
        .map_err(|e| format!("dialog worker failed: {e}"))
}
