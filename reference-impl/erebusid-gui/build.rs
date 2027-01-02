//! Tauri v2 build script: validates `tauri.conf.json`, the capability files
//! and embeds the static UI at compile time.

fn main() {
    tauri_build::build();
}
