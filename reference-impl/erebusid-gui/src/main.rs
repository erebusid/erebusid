//! `erebusid-gui` — the desktop interface of the ErebusID reference
//! implementation (§11.1).
//!
//! # Design: one engine, two front-ends
//!
//! The GUI is **not** a second implementation of the protocol tooling. It
//! embeds the `erebusid-cli` library and calls the same clap parser, the
//! same [`erebusid_cli::dispatch`] and the same error taxonomy the terminal
//! binary uses. Every button therefore runs byte-for-byte the same code path
//! as `erebusid-cli …`, returns the same canonical JSON, and maps failures to
//! the same exit-code contract — shown as a colour chip in the UI.
//!
//! # Capabilities
//!
//! On top of the command surface, the bridge exposes real OS-level helpers
//! (native file dialogs, file inspection with SHA-256 fingerprints, guarded
//! text-file writes) and multi-step batch execution for guided playbooks.
//! Every helper is fail-closed and privacy-preserving: key-shaped files are
//! never previewed, never overwritten, and key material never crosses the
//! IPC boundary (§10.4).
//!
//! # Privacy discipline (§10.4)
//!
//! The window renders a static page bundled at compile time (`ui/`). No CDN,
//! no analytics, no crash reporting, no update checks. The only network
//! traffic this app ever makes is what an explicitly-run `net` subcommand
//! performs (compiled in by default), to peers the user configured.
//!
//! # Secret handling (§10.4)
//!
//! The master key is never typed, stored or transmitted by the GUI: the user
//! supplies the **path** of a key file (typed, or picked in a native
//! dialog); the library reads it locally, exactly like the CLI's
//! `--key-file`. Key material never crosses the IPC boundary.

// Hide the console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli_bridge;

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            cli_bridge::describe,
            cli_bridge::execute,
            cli_bridge::run_batch,
            cli_bridge::app_version,
            cli_bridge::validate_key_file,
            cli_bridge::file_info,
            cli_bridge::write_text_file,
            cli_bridge::read_json_file,
            cli_bridge::pick_file,
            cli_bridge::pick_files,
            cli_bridge::pick_folder,
            cli_bridge::save_file
        ])
        .run(tauri::generate_context!())
        .expect("ErebusID GUI: failed to start the Tauri application");
}
