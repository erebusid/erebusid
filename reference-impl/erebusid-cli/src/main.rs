//! Thin binary wrapper around the `erebusid-cli` library.
//!
//! Everything — the clap tree, the dispatcher, the exit-code contract and
//! the tests — lives in the library crate (`src/lib.rs`) so that the desktop
//! GUI (`erebusid-gui`) executes the exact same code paths in-process. This
//! file exists only to satisfy the `erebusid-cli` binary target and keep the
//! packaged artifact name unchanged.

fn main() {
    erebusid_cli::run();
}
