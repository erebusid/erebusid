# ErebusID GUI (Tauri v2)

The graphical interface of ErebusID — built for people who do not live in a
terminal. The CLI remains the reference tool for node operators and power
users (§11.1); this GUI is **not** a second implementation: it embeds the
`erebusid-cli` *library* and executes the same functions, in the same
process, under the same exit-code contract. Every form also displays the
equivalent `erebusid-cli` command, so you can graduate to the terminal at
your own pace.

## Feature set

* **Live command tree** — the sidebar, the forms and the results are
  generated from the clap metadata of the embedded CLI (`describe`), so the
  interface can never drift from the executable.
* **Command palette** — `Ctrl+K`, fuzzy search across every subcommand.
* **Guided forms** — required/optional grouping, enum selects from clap
  `ValueEnum`s, multi-value fields rendered as one-value-per-line textareas
  (`--attestor`, `--attestation`), defaults as placeholders, inline
  validation of missing required fields, live argv preview.
* **Native file dialogs** (`tauri-plugin-dialog`) — pick key files, message
  files, request bundles and graphs with the OS picker; save dialogs for
  every output. The app never reads or writes a file the user did not
  explicitly choose.
* **Live file fingerprints** — every `FILE` input shows the real size and
  SHA-256 of the chosen file as you type, computed in Rust; a click shows a
  bounded preview. Files whose whole content is 64 hex characters are
  recognized as **master-key-shaped**: their preview is REFUSED and they can
  never be overwritten — key material never crosses the IPC boundary (§10.4).
* **Structured results** — collapsible JSON tree or raw view, copy JSON,
  copy CLI command, exit-code chip, error taxonomy (`ErebusIdError`
  variant), execution duration, and the **SHA-256 of every result** — the
  same digest family as the release `SHA256SUMS`.
* **Value chaining (→)** — every primitive in a result tree carries a
  "use this value" hook: pick any destination command and field, and the
  real value is piped there with a visible origin chip. Chaining is
  value-for-value; nothing is transformed or invented.
* **Playbooks** — guided multi-step workflows where every step is a REAL
  execution with its own result, duration and SHA-256:
  `Create an identity` · `Sign & verify a message` · `Commit & verify an
  opening` · `Derive a nullifier` · `Derive a context key to a file` · and
  the full **`Vouching ceremony (3-of-5)`** — candidate bundle → per-attestor
  request materialization (real `read_json_file` + user-chosen writes) →
  three attestor signatures under three different key files → attestation
  files → `verify-vouching`. The out-of-band human check (§4.2) is stated at
  every relevant step and never skipped; guided mode is the only mode for
  that playbook, on purpose.
* **Batch execution** — `run_batch` runs a command sequence in one IPC call
  (stop at the first failure or continue); the UI's "Run all at once" drives
  chained playbooks step by step with the same contract.
* **Activity log** — every execution of the window (time, argv, exit code,
  duration, result SHA-256), stored locally, exportable as JSON, clearable.
* **Identity card** — the Home view shows the identity produced by the last
  REAL `init` on this machine (pk_master, id_commit, key file, version,
  timestamp); it is filled exclusively by actual command output.
* **English / French interface** — every chrome string is translated; the
  clap help texts stay as shipped by the CLI. The choice is persisted.
* **Dark / light theme**, keyboard shortcuts (`Ctrl+K`, `Ctrl+Enter`,
  `Esc`), drag & drop of files onto any path field, static offline UI.

## Architecture

```
erebusid-gui/
├── src/main.rs        → Tauri startup, dialog plugin, 12 IPC commands
├── src/cli_bridge.rs  → describe (live clap tree) · execute (shared dispatch,
│                        async, SHA-256) · run_batch · app_version ·
│                        validate_key_file · file_info (key-shaped guard) ·
│                        write_text_file (guard) · read_json_file (guard) ·
│                        pick_file / pick_files / pick_folder / save_file
├── ui/                → static HTML/CSS/JS compiled into the binary (no npm)
├── capabilities/      → Tauri v2 permissions (core:default + dialog:default)
├── icons/             → generated icons (no external assets)
└── tauri.conf.json    → v2 configuration (window, CSP, bundle)
```

One engine, two front-ends:

```
            ┌────────────────────────────┐
  argv ───▶ │  Cli::try_parse_from       │
            │        │                   │
            │        ▼                   │
            │  dispatch(&cli, &ctx)      │──▶ Result<serde_json::Value>
            └────────────────────────────┘
                 ▲                    ▲
   terminal bin  │                    │  desktop GUI (Tauri)
   src/main.rs   │                    │  src/cli_bridge.rs
```

The binary maps the outcome to a process exit code; the GUI renders it as a
colour chip. Same code paths, same JSON, same contract.

## Build prerequisites (per OS)

| OS | Requirements |
|----|--------------|
| Linux | `libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev` + `pkg-config build-essential` |
| macOS | Xcode Command Line Tools (`xcode-select --install`) |
| Windows | Visual Studio Build Tools ("Desktop development with C++" workload); WebView2 ships with Windows 10/11 |

## Build and run

From `reference-impl/`:

```sh
cargo install tauri-cli --version "^2" --locked   # once
cargo tauri dev                                   # development
cargo tauri build                                 # production bundles
```

Without the Tauri CLI: `cargo run -p erebusid-gui` works in development
mode (no bundling).

The toolchain is pinned by `rust-toolchain.toml` (1.100.1) and dependencies
by `Cargo.lock` — same as the rest of the workspace. The GUI ships with the
`net` feature **compiled in by default**, so the real network commands
(libp2p DHT + gossip, §7) are part of the product; `hw` (Ledger APDU
encoders) stays opt-in because a Ledger needs the platform transport the
packaged webview does not provide. CI runs
`cargo check -p erebusid-gui --locked` + clippy in the dedicated `gui` job
(after installing the Linux webkit packages); the CLI-side jobs exclude the
GUI because their runners have no webkit2gtk.

## What this version does NOT do (honesty)

* No signed/notarized installers (macOS/Windows): distribution hardening is
  a separate step, required before any public rollout.
* No per-platform GUI bundling in the release pipeline yet: CI verifies the
  GUI compiles (check + clippy); installer bundling is a dedicated
  iteration.
* No Ledger `hw` feature by default (see above) — the APDU encoders exist
  and are tested in `erebusid-core`, but the desktop app does not provide a
  device transport; operators use the CLI for `hw` workflows.
* The ZK proving pipeline needs the ceremony artifacts (`.zkey`/`.wasm`)
  produced by the distributed ceremony (§9); until those are published, the
  GUI verifies what the ceremony publishes and fails closed on anything
  else — no proof is ever simulated.
