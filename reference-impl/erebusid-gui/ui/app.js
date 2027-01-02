/* ErebusID GUI — application logic (v3).
 *
 * Principles:
 *  - Every form is generated from the LIVE clap tree (`describe`), so the UI
 *    can never drift from the embedded `erebusid-cli`.
 *  - Every run goes through `execute` / `run_batch`, which call the SAME clap
 *    parser and the SAME dispatcher as the terminal binary, and return the
 *    contract exit code. The equivalent argv is always displayed. NOTHING is
 *    simulated: every visible number, hash and path comes from a real
 *    execution or a real file on this machine.
 *  - The master key is only ever referenced by PATH (§10.4); the Rust bridge
 *    refuses to preview or overwrite key-shaped files, so key material can
 *    never cross the IPC boundary.
 *  - No dependencies, no network in the UI itself: a static page compiled
 *    into the binary. Native dialogs (tauri-plugin-dialog) are used for file
 *    picking; the app never touches a file the user did not choose.
 */

"use strict";

/* Tauri v2 global API (withGlobalTauri = true), or a test harness bridge
 * (devtools smoke test) when the app runs outside the webview. */
const RAW_BRIDGE = window.__TAURI_TEST_BRIDGE__ || (window.__TAURI__ && window.__TAURI__.core);
const invoke = (...args) => RAW_BRIDGE.invoke(...args);

const $ = (sel) => document.querySelector(sel);
const $panel = $("#panel");

const LS_KEYS = {
  keyfile: "erebusid.keyfile",
  history: "erebusid.history",
  theme: "erebusid.theme",
  lang: "erebusid.lang",
  log: "erebusid.log",
  identity: "erebusid.identity",
};

/* ------------------------------------------------------------------ */
/* i18n — interface chrome only (clap help strings stay as shipped)     */
/* ------------------------------------------------------------------ */

const I18N = {
  en: {
    search: "Search commands…",
    home: "Home",
    playbooks: "Playbooks",
    recent: "Recent",
    aboutBtn: "About & exit codes",
    keyfileLabel: "Master key file",
    keyfileHint: "— path only; the key itself never leaves your machine (§10.4)",
    keyfilePh: "e.g. ~/.erebusid/master.key  (optional: EREBUSID_KEY environment variable)",
    unchecked: "unchecked",
    checking: "checking…",
    keyOk: "valid key file",
    keyBad: "invalid",
    dark: "☾ Dark",
    light: "☀ Light",
    requiredArgs: "Required arguments",
    optionalArgs: "Optional arguments",
    args: "Arguments",
    noArgs: "This command takes no arguments — press Run.",
    run: "Run  (Ctrl+Enter)",
    runStep: "Run this step",
    running: "running…",
    home2: "Home",
    fillRequired: "Fill the required fields",
    fillFirst: "Fill the required arguments first",
    treeView: "Tree view",
    rawJson: "Raw JSON",
    copyJson: "Copy JSON",
    copyCli: "Copy CLI command",
    saveReport: "Save report…",
    reportSaved: "Report written",
    saveReportFail: "Save cancelled",
    useValue: "Use this value in another command",
    chooseDest: "Choose a destination command and field",
    chooserPh: "Filter commands and fields…",
    noMatch: "No destination matches",
    from: "from",
    required: "is required",
    exitMeaning: { success: "success", usage: "usage", crypto: "crypto / protocol", network: "network", internal: "internal", unknown: "unknown" },
    // home
    tagline: "Sovereign identity through primordial darkness — the protocol belongs to those who verify it.",
    identityCard: "Your identity (from the last real init on this machine)",
    identityNone: "No identity created yet on this machine — run “Create an identity” below. This card is filled by REAL command output only.",
    howTitle: "How this works",
    howBody: "Every screen in this menu runs <strong>exactly</strong> the matching <code>erebusid-cli</code> command — same parser, same dispatcher, same exit code — inside this process. Nothing else.",
    howMuted: "The equivalent terminal command is shown under each form, so you can graduate to the CLI at your own pace.",
    keyTitle: "Your master key (§10.4)",
    keyBody: "This app will <strong>never</strong> ask for the key itself — only the <strong>path</strong> of a file holding 64 hex characters (32 bytes). The library reads it locally and scrubs its memory after use. The Rust bridge even <em>refuses</em> to preview or overwrite key-shaped files.",
    keyMuted: "Alternative: the <code>EREBUSID_KEY</code> environment variable.",
    exitTitle: "Exit codes (stable contract)",
    privacyTitle: "Privacy",
    privacyBody: "No telemetry, no crash reporting, no update checks, no CDN. This window is a static page compiled into the binary; the only network traffic it can ever make is an explicit <code>net</code> command to peers you configured.",
    netTitle: "Network included",
    netBody: "This build ships the real <code>net</code> commands (libp2p DHT + gossip, §7): peering, publishing, fetching, registry replication. Every net run still asks you for the peers and context; nothing dials out by itself.",
    // playbooks
    pbTitle: "Playbooks",
    pbIntro: "Guided, multi-step workflows. Every step is a REAL command execution with its own result, duration and SHA-256 — a playbook only chains outputs between steps, it never invents anything.",
    pbOpen: "Open",
    pbPreflight: "Fill in once — every step below uses these values",
    pbStart: "Start guided run",
    pbRunAll: "Run all at once",
    pbGuidedOnly: "Guided mode only (human-in-the-loop is part of the ceremony)",
    pbStep: "step",
    pbOf: "of",
    pbQuit: "Back to playbook",
    pbAbort: "Abort run",
    pbRestart: "Restart playbook",
    pbDone: "Playbook finished",
    pbAllSteps: "All steps completed successfully.",
    pbFailed: "The playbook stopped at this step (see the error below).",
    pbNextHint: "Step succeeded — continue below.",
    pbPickSave: "Choose where to save…",
    pbExtracted: "written",
    pbArtifact: "artifact",
    pbExtractNote: "This extracts a JSON subtree from a real file on disk and writes it to a path you choose — nothing is generated, nothing is simulated.",
    pbSaveAtt: "This writes the attestation JSON the command just produced to a file you choose.",
    // log
    logTitle: "Activity log",
    logIntro: "Every real execution of this window, oldest first. Stored locally only; export or clear it below.",
    logExport: "Export log…",
    logClear: "Clear log",
    logTime: "time (local)",
    logCommand: "command",
    logExit: "exit",
    logMs: "ms",
    logSha: "result SHA-256",
    logEmpty: "No executions yet.",
    // about
    aboutH1: "About ErebusID",
    aboutMuted: "GUI v{gui} · embedded CLI v{cli} · Apache-2.0 · reference implementation of the ErebusID specification.",
    aboutEngine: "One engine, two front-ends",
    aboutEngineP: "This desktop app embeds the <code>erebusid-cli</code> library. Each button parses your input with the CLI's own clap tree and runs the same dispatcher as the terminal binary. The command palette, the forms and the result panels are generated from live clap metadata — the interface cannot drift from the executable.",
    aboutExit: "Exit-code contract",
    aboutExit0: "operation completed successfully",
    aboutExit1: "usage error (bad arguments / malformed input)",
    aboutExit2: "cryptographic or protocol failure",
    aboutExit3: "network failure (DHT / gossip / transport)",
    aboutExit4: "environment or internal error",
    aboutPrivacy: "Privacy (§10.4)",
    aboutPrivacyP: "No telemetry, no analytics, no crash reporting, no update checks — ever. No CDN: this window renders a static page compiled into the binary. Network traffic only happens if you explicitly run a <code>net</code> subcommand, and only to peers you configured.",
    aboutSecret: "Secret handling (§10.4)",
    aboutSecretP: "The master key is never typed into this app, never stored by it and never sent across its IPC boundary. You provide the <strong>path</strong> of a key file; the library reads it locally, exactly like the CLI's <code>--key-file</code>, and zeroizes key material after use.",
    // file chips
    fSize: "size",
    fPreview: "preview",
    fKeyShape: "master-key-shaped — preview withheld (§10.4)",
    fMissing: "file not found",
    fPreviewTitle: "First bytes (UTF-8, max 512)",
    // drop
    dropHere: "Drop the file here",
    dropFilled: "File path dropped",
    // misc
    copied: "Copied",
    cannotReplay: "Cannot replay this entry",
    commandsTitle: "Commands",
    privacyFoot: 'No telemetry. No network except an explicit <code>net</code> command.<br />Everything runs on your machine.',
    onePerLine: "one value per line",
    pickFile: "Pick a file…",
    saveAs: "Save as…",
    confirmClear: "Clear the whole activity log?",
  },
  fr: {
    search: "Rechercher une commande…",
    home: "Accueil",
    playbooks: "Playbooks",
    recent: "Récents",
    aboutBtn: "À propos & codes de sortie",
    keyfileLabel: "Fichier de clé maîtresse",
    keyfileHint: "— chemin uniquement ; la clé ne quitte jamais votre machine (§10.4)",
    keyfilePh: "ex. ~/.erebusid/master.key  (option : variable d'environnement EREBUSID_KEY)",
    unchecked: "non vérifié",
    checking: "vérification…",
    keyOk: "fichier de clé valide",
    keyBad: "invalide",
    dark: "☾ Sombre",
    light: "☀ Clair",
    requiredArgs: "Arguments requis",
    optionalArgs: "Arguments optionnels",
    args: "Arguments",
    noArgs: "Cette commande ne prend aucun argument — appuyez sur Exécuter.",
    run: "Exécuter  (Ctrl+Entrée)",
    runStep: "Exécuter cette étape",
    running: "en cours…",
    home2: "Accueil",
    fillRequired: "Remplissez d'abord les arguments requis",
    fillFirst: "Remplissez d'abord les arguments requis",
    treeView: "Vue arbre",
    rawJson: "JSON brut",
    copyJson: "Copier le JSON",
    copyCli: "Copier la commande CLI",
    saveReport: "Enregistrer le rapport…",
    reportSaved: "Rapport écrit",
    saveReportFail: "Enregistrement annulé",
    useValue: "Utiliser cette valeur dans une autre commande",
    chooseDest: "Choisissez la commande et le champ de destination",
    chooserPh: "Filtrer les commandes et les champs…",
    noMatch: "Aucune destination ne correspond",
    from: "de",
    required: "est requis",
    exitMeaning: { success: "succès", usage: "usage", crypto: "crypto / protocole", network: "réseau", internal: "interne", unknown: "inconnu" },
    tagline: "Identité souveraine issue des ténèbres primordiales — le protocole appartient à ceux qui le vérifient.",
    identityCard: "Votre identité (issue du dernier init réel sur cette machine)",
    identityNone: "Aucune identité créée pour l'instant — lancez « Créer une identité » ci-dessous. Cette carte n'est remplie que par des sorties de commandes RÉELLES.",
    howTitle: "Comment ça marche",
    howBody: "Chaque écran de ce menu exécute <strong>exactement</strong> la commande <code>erebusid-cli</code> correspondante — même parseur, même dispatcher, même code de sortie — dans ce processus. Rien d'autre.",
    howMuted: "La commande équivalente du terminal est affichée sous chaque formulaire : passez au CLI à votre rythme.",
    keyTitle: "Votre clé maîtresse (§10.4)",
    keyBody: "Cette application ne vous demandera <strong>jamais</strong> la clé elle-même — uniquement le <strong>chemin</strong> d'un fichier contenant 64 caractères hexadécimaux (32 octets). La bibliothèque le lit localement et efface la mémoire après usage. Le pont Rust refuse même d'afficher ou d'écraser un fichier de forme « clé ».",
    keyMuted: "Alternative : la variable d'environnement <code>EREBUSID_KEY</code>.",
    exitTitle: "Codes de sortie (contrat stable)",
    privacyTitle: "Vie privée",
    privacyBody: "Pas de télémétrie, pas de rapport de plantage, pas de vérification de mise à jour, pas de CDN. Cette fenêtre est une page statique compilée dans le binaire ; le seul trafic réseau possible est une commande <code>net</code> explicite vers des pairs que vous configurez.",
    netTitle: "Réseau inclus",
    netBody: "Cette version embarque les vraies commandes <code>net</code> (DHT libp2p + gossip, §7) : peering, publication, récupération, réplication de registre. Chaque appel réseau reste à votre initiative : rien ne se connecte tout seul.",
    pbTitle: "Playbooks",
    pbIntro: "Des workflows guidés en plusieurs étapes. Chaque étape est une EXÉCUTION réelle avec son résultat, sa durée et son SHA-256 — un playbook ne fait que chaîner les sorties entre les étapes, il n'invente rien.",
    pbOpen: "Ouvrir",
    pbPreflight: "À remplir une fois — chaque étape ci-dessous utilisera ces valeurs",
    pbStart: "Démarrer le mode guidé",
    pbRunAll: "Tout exécuter d'un coup",
    pbGuidedOnly: "Mode guidé uniquement (la présence humaine fait partie de la cérémonie)",
    pbStep: "étape",
    pbOf: "sur",
    pbQuit: "Retour au playbook",
    pbAbort: "Abandonner",
    pbRestart: "Recommencer le playbook",
    pbDone: "Playbook terminé",
    pbAllSteps: "Toutes les étapes se sont terminées avec succès.",
    pbFailed: "Le playbook s'est arrêté à cette étape (voir l'erreur ci-dessous).",
    pbNextHint: "Étape réussie — continuez ci-dessous.",
    pbPickSave: "Choisir où enregistrer…",
    pbExtracted: "écrit",
    pbArtifact: "artefact",
    pbExtractNote: "Ceci extrait un sous-arbre JSON d'un vrai fichier du disque et l'écrit à un chemin que vous choisissez — rien n'est généré, rien n'est simulé.",
    pbSaveAtt: "Ceci écrit le JSON d'attestation que la commande vient de produire dans un fichier que vous choisissez.",
    logTitle: "Journal d'activité",
    logIntro: "Chaque exécution réelle de cette fenêtre, de la plus ancienne à la plus récente. Stocké localement uniquement ; exportez-le ou effacez-le ci-dessous.",
    logExport: "Exporter le journal…",
    logClear: "Effacer le journal",
    logTime: "heure (locale)",
    logCommand: "commande",
    logExit: "sortie",
    logMs: "ms",
    logSha: "SHA-256 du résultat",
    logEmpty: "Aucune exécution pour l'instant.",
    aboutH1: "À propos d'ErebusID",
    aboutMuted: "GUI v{gui} · CLI embarqué v{cli} · Apache-2.0 · implémentation de référence de la spécification ErebusID.",
    aboutEngine: "Un moteur, deux interfaces",
    aboutEngineP: "Cette application de bureau embarque la bibliothèque <code>erebusid-cli</code>. Chaque bouton analyse votre entrée avec l'arbre clap du CLI et exécute le même dispatcher que le binaire du terminal. La palette, les formulaires et les résultats sont générés depuis les métadonnées clap réelles — l'interface ne peut pas diverger de l'exécutable.",
    aboutExit: "Contrat des codes de sortie",
    aboutExit0: "opération terminée avec succès",
    aboutExit1: "erreur d'usage (mauvais arguments / entrée malformée)",
    aboutExit2: "échec cryptographique ou de protocole",
    aboutExit3: "échec réseau (DHT / gossip / transport)",
    aboutExit4: "erreur d'environnement ou interne",
    aboutPrivacy: "Vie privée (§10.4)",
    aboutPrivacyP: "Pas de télémétrie, pas d'analytique, pas de rapport de plantage, pas de vérification de mise à jour — jamais. Pas de CDN : cette fenêtre affiche une page statique compilée dans le binaire. Le trafic réseau n'a lieu que si vous exécutez explicitement une sous-commande <code>net</code>, et uniquement vers des pairs que vous configurez.",
    aboutSecret: "Gestion des secrets (§10.4)",
    aboutSecretP: "La clé maîtresse n'est jamais tapée dans cette application, jamais stockée par elle et jamais envoyée au-delà de sa frontière IPC. Vous fournissez le <strong>chemin</strong> d'un fichier de clé ; la bibliothèque le lit localement, exactement comme le <code>--key-file</code> du CLI, et efface la mémoire après usage.",
    fSize: "taille",
    fPreview: "aperçu",
    fKeyShape: "de forme « clé maîtresse » — aperçu refusé (§10.4)",
    fMissing: "fichier introuvable",
    fPreviewTitle: "Premiers octets (UTF-8, max 512)",
    dropHere: "Déposez le fichier ici",
    dropFilled: "Chemin du fichier déposé",
    copied: "Copié",
    cannotReplay: "Impossible de rejouer cette entrée",
    commandsTitle: "Commandes",
    privacyFoot: 'Pas de télémétrie. Pas de réseau hors une commande <code>net</code> explicite.<br />Tout s\u2019exécute sur votre machine.',
    onePerLine: "une valeur par ligne",
    pickFile: "Choisir un fichier…",
    saveAs: "Enregistrer sous…",
    confirmClear: "Effacer tout le journal d'activité ?",
  },
};

function t(key) {
  const lang = state.lang;
  const dict = I18N[lang] || I18N.en;
  if (dict[key] !== undefined) return dict[key];
  return I18N.en[key] !== undefined ? I18N.en[key] : key;
}

/* ------------------------------------------------------------------ */
/* state                                                               */
/* ------------------------------------------------------------------ */

const LS_KEYS_HIDDEN = LS_KEYS; // (kept for clarity; all LS keys above)

const state = {
  tree: null,        // clap tree from `describe`
  selected: null,    // { path: [...], node: {...} }
  keyFile: localStorage.getItem(LS_KEYS.keyfile) || "",
  history: JSON.parse(localStorage.getItem(LS_KEYS.history) || "[]"),
  versions: null,    // { gui, cli, features: { net, hw } }
  flat: [],          // flattened command list for the palette
  lastResult: null,  // { res, argv }
  resultView: "tree",
  paletteIndex: 0,
  paletteMatches: [],
  lang: localStorage.getItem(LS_KEYS.lang) || "en",
  theme: localStorage.getItem(LS_KEYS.theme) || "dark",
  log: JSON.parse(localStorage.getItem(LS_KEYS.log) || "[]"),
  identity: (() => {
    try { return JSON.parse(localStorage.getItem(LS_KEYS.identity) || "null"); }
    catch { return null; }
  })(),
  view: { kind: "home" },          // current view descriptor (re-rendered on i18n/theme change)
  chainTargets: [],                // flat list of (command, arg) for the chooser
  chooserValue: null,              // value being chained
  chooserSource: "",               // human description of the chain origin
  chooserIndex: 0,
  chooserMatches: [],
  pb: null,                        // active playbook run state
};

/* ------------------------------------------------------------------ */
/* utilities                                                           */
/* ------------------------------------------------------------------ */

function toast(msg, kind) {
  const el = document.createElement("div");
  el.className = "toast " + (kind || "");
  el.textContent = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function copyText(text, okMsg) {
  navigator.clipboard.writeText(text)
    .then(() => toast(okMsg || t("copied"), "ok"))
    .catch(() => toast(t("copied"), "ok"));
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function debounce(fn, ms) {
  let h = null;
  return (...args) => {
    clearTimeout(h);
    h = setTimeout(() => fn(...args), ms);
  };
}

function nowLocal() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) +
    " " + p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
}

/* ------------------------------------------------------------------ */
/* boot                                                                */
/* ------------------------------------------------------------------ */

async function boot() {
  document.documentElement.dataset.theme = state.theme;
  $("#lang").value = state.lang;
  bindGlobalKeys();
  bindTopbar();
  applyStaticI18n();
  $("#theme-btn").textContent = state.theme === "dark" ? t("dark") : t("light");
  bindDragDrop();

  $("#keyfile").value = state.keyFile;
  $("#keyfile").addEventListener("input", debounce(onKeyfileChange, 350));
  $("#keyfile").addEventListener("change", () => onKeyfileChange());
  $("#keyfile-pick").addEventListener("click", pickKeyfile);

  // The static Home entry in the sidebar (a latent v2 gap: it had no
  // handler, so the button did nothing).
  const homeNav = document.querySelector('#nav [data-home]');
  if (homeNav) {
    homeNav.addEventListener("click", () => {
      state.pb = null;
      setActiveNav(homeNav);
      renderHome();
    });
  }

  try {
    state.tree = await invoke("describe");
    state.versions = await invoke("app_version");
  } catch (e) {
    toast("bridge error: " + e, "bad");
    return;
  }
  $("#version").textContent = "GUI v" + state.versions.gui + " · CLI v" + state.versions.cli;
  buildFlatIndex();
  buildChainTargets();
  renderSidebar();
  renderHistory();
  renderHome();
  onKeyfileChange();
}

function bindTopbar() {
  $("#theme-btn").addEventListener("click", toggleTheme);
  $("#lang").addEventListener("change", () => {
    state.lang = $("#lang").value;
    localStorage.setItem(LS_KEYS.lang, state.lang);
    document.documentElement.lang = state.lang;
    applyStaticI18n();
    renderSidebar();
    renderHistory();
    rerender();
  });
}

/* Translate the static chrome (top bar, sidebar foot, overlay placeholders). */
function applyStaticI18n() {
  const lbl = $("#keyfile-label");
  if (lbl) {
    lbl.childNodes[0].textContent = t("keyfileLabel") + " ";
    $("#keyfile-hint").textContent = t("keyfileHint");
  }
  $("#keyfile").placeholder = t("keyfilePh");
  $("#palette-label").textContent = t("search");
  $("#palette-input").placeholder = t("search");
  $("#chooser-input").placeholder = t("chooserPh");
  $("#drop-box").textContent = t("dropHere");
  const aboutBtn = $("#about-btn");
  if (aboutBtn) aboutBtn.textContent = t("aboutBtn");
  const foot = $("#privacy-foot");
  if (foot) foot.innerHTML = t("privacyFoot");
  const homeNav = document.querySelector('#nav [data-home]');
  if (homeNav) homeNav.textContent = t("home");
}

function rerender() {
  const v = state.view;
  if (v.kind === "home") renderHome();
  else if (v.kind === "command") openCommand(v.path, v.node, v.prefill);
  else if (v.kind === "playbook-list") renderPlaybookList();
  else if (v.kind === "playbook") renderPlaybookIntro(v.id);
  else if (v.kind === "playbook-run") { if (state.pb) renderPlaybookStep(); else renderPlaybookList(); }
  else if (v.kind === "log") renderLog();
  else if (v.kind === "about") renderAbout();
}

function toggleTheme() {
  state.theme = state.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = state.theme;
  localStorage.setItem(LS_KEYS.theme, state.theme);
  $("#theme-btn").textContent = state.theme === "dark" ? t("dark") : t("light");
}

function bindGlobalKeys() {
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openPalette();
    } else if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      const run = document.getElementById("run");
      if (run && !run.disabled) run.click();
    } else if (e.key === "Escape") {
      if (!$("#palette").hidden) closePalette();
      else if (!$("#chooser").hidden) closeChooser();
    }
  });

  $("#palette-open").addEventListener("click", openPalette);
  $("#palette").addEventListener("click", (e) => {
    if (e.target.id === "palette") closePalette();
  });
  $("#palette-input").addEventListener("input", renderPalette);
  $("#palette-input").addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); movePalette(1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); movePalette(-1); }
    else if (e.key === "Enter") { e.preventDefault(); acceptPalette(); }
  });
  $("#about-btn").addEventListener("click", renderAbout);
  $("#chooser-input").addEventListener("input", renderChooser);
  $("#chooser-input").addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); moveChooser(1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); moveChooser(-1); }
    else if (e.key === "Enter") { e.preventDefault(); acceptChooser(); }
  });
  $("#chooser").addEventListener("click", (e) => {
    if (e.target.id === "chooser") closeChooser();
  });
}

/* ------------------------------------------------------------------ */
/* master-key row (path only, §10.4)                                   */
/* ------------------------------------------------------------------ */

function onKeyfileChange() {
  state.keyFile = $("#keyfile").value.trim();
  localStorage.setItem(LS_KEYS.keyfile, state.keyFile);
  validateKeyFile();
}

async function validateKeyFile() {
  const chip = $("#keyfile-status");
  chip.className = "status-chip pending";
  chip.textContent = t("checking");
  try {
    const res = await invoke("validate_key_file", { path: state.keyFile || "" });
    if (!state.keyFile) {
      chip.textContent = t("unchecked");
      chip.className = "status-chip pending";
      chip.title = "";
      return;
    }
    if (res.looks_valid) {
      chip.textContent = "✓ " + t("keyOk");
      chip.className = "status-chip ok";
    } else {
      chip.textContent = "✕ " + t("keyBad");
      chip.className = "status-chip bad";
    }
    chip.title = res.hint || "";
  } catch (e) {
    chip.textContent = t("unchecked");
    chip.className = "status-chip pending";
    chip.title = String(e);
  }
}

async function pickKeyfile() {
  try {
    const path = await invoke("pick_file", {
      title: t("keyfileLabel"),
      filters: [{ name: "ErebusID master key", extensions: ["key", "txt", ""] }],
    });
    if (path) {
      $("#keyfile").value = path;
      onKeyfileChange();
    }
  } catch (e) {
    toast(String(e), "bad");
  }
}

/* ------------------------------------------------------------------ */
/* drag & drop → fill the focused path field                            */
/* ------------------------------------------------------------------ */

let dropTarget = null;

function bindDragDrop() {
  document.addEventListener("focusin", (e) => {
    if (e.target && e.target.tagName === "INPUT" && e.target.type === "text") dropTarget = e.target;
  });
  if (window.__TAURI__ && window.__TAURI__.event && window.__TAURI__.event.listen) {
    window.__TAURI__.event.listen("tauri://drag-enter", () => {
      $("#drop-overlay").hidden = false;
    });
    window.__TAURI__.event.listen("tauri://drag-leave", () => {
      $("#drop-overlay").hidden = true;
    });
    window.__TAURI__.event.listen("tauri://drag-drop", (ev) => {
      $("#drop-overlay").hidden = true;
      const paths = ev && ev.payload && ev.payload.paths;
      if (!paths || !paths.length) return;
      const target = (dropTarget && document.contains(dropTarget)) ? dropTarget : $("#keyfile");
      target.value = paths[0];
      target.dispatchEvent(new Event("input", { bubbles: true }));
      target.focus();
      toast(t("dropFilled") + ": " + paths[0], "ok");
    });
  }
}

/* ------------------------------------------------------------------ */
/* sidebar                                                             */
/* ------------------------------------------------------------------ */

function walk(node, fn, path) {
  fn(node, path);
  for (const sc of node.subcommands || []) {
    walk(sc, fn, path.concat(sc.name));
  }
}

function buildFlatIndex() {
  state.flat = [];
  walk(state.tree, (node, path) => {
    state.flat.push({ path, node, label: path.join(" ") || node.name, about: node.about || "" });
  }, []);
}

function renderSidebar() {
  const $nav = $("#nav");
  $nav.querySelectorAll(".nav-item:not([data-home]), .nav-group, .nav-group-title")
    .forEach((el) => el.remove());

  // Home + Playbooks section title
  const pbTitle = document.createElement("div");
  pbTitle.className = "nav-group-title";
  pbTitle.textContent = t("playbooks");
  $nav.appendChild(pbTitle);

  for (const pb of PLAYBOOKS) {
    const btn = document.createElement("button");
    btn.className = "nav-item";
    const dot = document.createElement("span");
    dot.className = "pb-dot";
    dot.textContent = "◆";
    btn.appendChild(dot);
    btn.appendChild(document.createTextNode(pb.title[state.lang] || pb.title.en));
    btn.addEventListener("click", () => {
      setActiveNav(btn);
      renderPlaybookIntro(pb.id);
    });
    $nav.appendChild(btn);
  }

  // Commands section title
  const cmdTitle = document.createElement("div");
  cmdTitle.className = "nav-group-title";
  cmdTitle.textContent = t("commandsTitle");
  $nav.appendChild(cmdTitle);

  walk(state.tree, (node, path) => {
    if (!path.length) return;
    const btn = navButton(node, path);
    $nav.appendChild(btn);
  }, []);
}

function navButton(node, path) {
  const btn = document.createElement("button");
  btn.className = "nav-item";
  btn.textContent = path.join(" ");
  btn.addEventListener("click", () => {
    setActiveNav(btn);
    openCommand(path, node);
  });
  return btn;
}

function setActiveNav(btn) {
  $("#nav").querySelectorAll(".nav-item").forEach((el) => el.classList.remove("active"));
  if (btn) btn.classList.add("active");
}

function featureBadge(name, on) {
  const b = document.createElement("span");
  b.className = "badge" + (on ? "" : " off");
  b.innerHTML = name + " <b>" + (on ? "on" : "off") + "</b>";
  b.title = on
    ? "compiled into this binary"
    : "not compiled into this binary (build with the feature to enable)";
  return b;
}

/* ------------------------------------------------------------------ */
/* home                                                                */
/* ------------------------------------------------------------------ */

function renderHome() {
  state.view = { kind: "home" };
  state.selected = null;
  $panel.innerHTML = "";

  const home = document.createElement("div");
  home.className = "home";

  const h1 = document.createElement("h1");
  h1.textContent = "ErebusID";
  home.appendChild(h1);

  const tag = document.createElement("p");
  tag.className = "tagline";
  tag.textContent = t("tagline");
  home.appendChild(tag);

  if (state.versions) {
    const badges = document.createElement("div");
    badges.className = "badges";
    const v = document.createElement("span");
    v.className = "badge";
    v.innerHTML = "GUI <b>v" + escapeHtml(state.versions.gui) + "</b>";
    badges.appendChild(v);
    const c = document.createElement("span");
    c.className = "badge";
    c.innerHTML = "CLI <b>v" + escapeHtml(state.versions.cli) + "</b>";
    badges.appendChild(c);
    badges.appendChild(featureBadge("net", state.versions.features.net));
    badges.appendChild(featureBadge("hw", state.versions.features.hw));
    home.appendChild(badges);
  }

  // Identity card — filled ONLY by a real init result on this machine.
  const idCard = document.createElement("div");
  idCard.className = "id-card";
  const idH = document.createElement("h3");
  idH.textContent = t("identityCard");
  idCard.appendChild(idH);
  if (state.identity && state.identity.value && state.identity.value.pk_master) {
    const rows = [
      ["pk_master", state.identity.value.pk_master],
      ["id_commit", state.identity.value.id_commit],
      ["key_file", state.identity.value.key_file],
      ["version", "v" + state.identity.value.identity_version],
    ];
    for (const [k, v] of rows) {
      const r = document.createElement("div");
      r.className = "id-row";
      const kEl = document.createElement("span");
      kEl.className = "id-k";
      kEl.textContent = k;
      const vEl = document.createElement("span");
      vEl.className = "id-v";
      vEl.textContent = v;
      r.appendChild(kEl); r.appendChild(vEl);
      idCard.appendChild(r);
    }
    const d = document.createElement("div");
    d.className = "id-date";
    d.textContent = t("logTime") + ": " + state.identity.at;
    idCard.appendChild(d);
  } else {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = t("identityNone");
    idCard.appendChild(p);
  }
  home.appendChild(idCard);

  const quick = document.createElement("div");
  quick.className = "quick";
  const identityPb = PLAYBOOKS.find((p) => p.id === "identity-create");
  const quickDefs = [
    { label: t("pbOpen") + ": " + (identityPb ? identityPb.title[state.lang] : ""), act: () => renderPlaybookIntro("identity-create") },
    { path: ["keys"], label: "keys" },
    { path: ["sign"], label: "sign" },
    { path: ["wot"], label: "wot" },
  ];
  for (const q of quickDefs) {
    const b = document.createElement("button");
    b.className = "primary";
    if (q.act) b.addEventListener("click", q.act);
    else if (q.path) {
      const found = findNode(q.path);
      if (!found) continue;
      b.addEventListener("click", () => openCommand(q.path, found));
    } else continue;
    b.textContent = q.label;
    quick.appendChild(b);
  }
  home.appendChild(quick);

  const cards = document.createElement("div");
  cards.className = "cards";
  let cardsHtml = `
    <div class="card">
      <h3>${escapeHtml(t("howTitle"))}</h3>
      <p>${t("howBody")}</p>
      <p class="muted">${t("howMuted")}</p>
    </div>
    <div class="card">
      <h3>${escapeHtml(t("keyTitle"))}</h3>
      <p>${t("keyBody")}</p>
      <p class="muted">${t("keyMuted")}</p>
    </div>
    <div class="card">
      <h3>${escapeHtml(t("exitTitle"))}</h3>
      <ul>
        <li>0 — ${escapeHtml(t("exitMeaning").success)}</li>
        <li>1 — ${escapeHtml(t("exitMeaning").usage)}</li>
        <li>2 — ${escapeHtml(t("exitMeaning").crypto)}</li>
        <li>3 — ${escapeHtml(t("exitMeaning").network)}</li>
        <li>4 — ${escapeHtml(t("exitMeaning").internal)}</li>
      </ul>
    </div>
    <div class="card">
      <h3>${escapeHtml(t("privacyTitle"))}</h3>
      <p>${t("privacyBody")}</p>
    </div>`;
  if (state.versions && state.versions.features.net) {
    cardsHtml += `
    <div class="card">
      <h3>${escapeHtml(t("netTitle"))}</h3>
      <p>${t("netBody")}</p>
    </div>`;
  }
  cards.innerHTML = cardsHtml;
  home.appendChild(cards);
  $panel.appendChild(home);
}

function findNode(path) {
  let node = state.tree;
  for (const seg of path) {
    const next = (node.subcommands || []).find((s) => s.name === seg);
    if (!next) return null;
    node = next;
  }
  return node;
}

/* ------------------------------------------------------------------ */
/* command form                                                        */
/* ------------------------------------------------------------------ */

function openCommand(path, node, prefill) {
  state.view = { kind: "command", path, node };
  state.selected = { path, node };
  $panel.innerHTML = "";

  const head = document.createElement("div");
  head.className = "cmd-head";
  const p = document.createElement("div");
  p.className = "cmd-path";
  p.textContent = "erebusid-cli " + path.join(" ");
  head.appendChild(p);
  $panel.appendChild(head);

  const about = document.createElement("p");
  about.className = "cmd-about";
  about.textContent = node.long_about || node.about || "";
  $panel.appendChild(about);

  const localArgs = (node.args || []).filter((a) => !a.global);
  const required = localArgs.filter((a) => a.required);
  const optional = localArgs.filter((a) => !a.required);

  const form = document.createElement("div");
  form.id = "form";

  if (required.length) {
    const fs = fieldset(t("requiredArgs"));
    for (const a of required) fs.appendChild(renderField(a, true, path));
    form.appendChild(fs);
  }
  if (optional.length) {
    const fs = fieldset(required.length ? t("optionalArgs") : t("args"));
    for (const a of optional) fs.appendChild(renderField(a, false, path));
    form.appendChild(fs);
  }
  if (!localArgs.length) {
    const none = document.createElement("p");
    none.className = "no-args";
    none.textContent = t("noArgs");
    form.appendChild(none);
  }
  $panel.appendChild(form);

  const runRow = document.createElement("div");
  runRow.className = "run-row";
  const run = document.createElement("button");
  run.className = "primary";
  run.id = "run";
  run.textContent = t("run");
  run.addEventListener("click", runCommand);
  runRow.appendChild(run);

  const homeBtn = document.createElement("button");
  homeBtn.className = "ghost";
  homeBtn.textContent = t("home2");
  homeBtn.addEventListener("click", () => { setActiveNav(null); renderHome(); });
  runRow.appendChild(homeBtn);
  $panel.appendChild(runRow);

  const eq = document.createElement("div");
  eq.className = "equivalent";
  eq.id = "equivalent";
  eq.title = "Click to copy the equivalent CLI command";
  eq.addEventListener("click", () => copyText("$ " + eq.textContent.replace(/^\$ /, ""), t("copyCli")));
  $panel.appendChild(eq);
  updateEquivalent();

  const result = document.createElement("div");
  result.className = "result";
  result.id = "result";
  $panel.appendChild(result);

  // Apply a chain prefill (single { argId, value, source }) or a playbook
  // prefill map { argId: value }.
  if (prefill) {
    if (prefill.argId) {
      applyValueToField(prefill.argId, prefill.value, prefill.source);
    } else {
      for (const [argId, value] of Object.entries(prefill)) {
        applyValueToField(argId, value, null);
      }
    }
    updateEquivalent();
  }
}

/* Write a value into a field (input / select / textarea line / checkbox). */
function applyValueToField(argId, value, source) {
  const el = document.querySelector('#form [data-id="' + argId + '"]');
  if (!el) return;
  const arg = findArg(argId);
  if (!arg) return;
  if (el.type === "checkbox") {
    el.checked = value === true;
  } else if (el.tagName === "TEXTAREA") {
    // Array (or one value) → lines; never duplicate a line.
    const values = Array.isArray(value) ? value.map(String) : [String(value)];
    const existing = el.value.split("\n").map((l) => l.trim()).filter((l) => l);
    for (const v of values) if (!existing.includes(v)) existing.push(v);
    el.value = existing.join("\n");
  } else if (el.tagName === "SELECT") {
    el.value = typeof value === "object" ? JSON.stringify(value) : String(value);
  } else {
    el.value = typeof value === "object" ? JSON.stringify(value) : String(value);
  }
  const field = el.closest(".field");
  clearMissing(field);
  el.dispatchEvent(new Event("input", { bubbles: true }));
  if (source) attachChainChip(field, source);
}

/* Chain chip: where the prefilled value came from (a real previous result). */
function attachChainChip(field, source) {
  if (!field) return;
  const old = field.querySelector(".chain-chip");
  if (old) old.remove();
  const chip = document.createElement("div");
  chip.className = "chain-chip";
  const txt = document.createElement("span");
  txt.textContent = "← " + t("from") + " " + source;
  chip.appendChild(txt);
  const x = document.createElement("button");
  x.className = "chain-x";
  x.textContent = "✕";
  x.title = "clear";
  x.addEventListener("click", () => {
    const el = field.querySelector("[data-id]");
    if (el) { el.value = ""; el.dispatchEvent(new Event("input", { bubbles: true })); }
    chip.remove();
  });
  chip.appendChild(x);
  field.appendChild(chip);
}

function fieldset(legend) {
  const fs = document.createElement("fieldset");
  fs.className = "args";
  const lg = document.createElement("legend");
  lg.textContent = legend;
  fs.appendChild(lg);
  return fs;
}

/* Is this FILE arg an OUTPUT (save dialog) rather than an input? */
function isOutputFile(path, arg) {
  if (arg.id === "out") return true;
  // `init --key-file` writes the key file.
  if (path.length === 1 && path[0] === "init" && arg.id === "key-file") return true;
  return false;
}

const FILE_FILTERS = [
  { name: "JSON", extensions: ["json"] },
  { name: "Key files", extensions: ["key", "txt"] },
  { name: "All files", extensions: ["*"] },
];

/* One control per clap argument: text, switch, enum select, multi textarea
 * (repeated flags), FILE with native picker + live file-info chip. */
function renderField(arg, required, path) {
  const field = document.createElement("div");
  field.className = "field";
  // The WRAPPER carries data-field-id (not data-id): only the control inside
  // may answer `#form [data-id=…]` queries (buildArgv, prefill, history).
  field.dataset.fieldId = arg.id;

  const label = document.createElement("label");
  const flag = document.createElement("span");
  flag.className = "flag";
  flag.textContent = arg.positional
    ? arg.id
    : (arg.long ? "--" + arg.long : "-" + arg.short);
  label.appendChild(flag);

  if (arg.required) {
    const req = document.createElement("span");
    req.className = "req";
    req.title = "required argument";
    req.textContent = "*";
    label.appendChild(req);
  }
  if (arg.value_name) {
    const vn = document.createElement("span");
    vn.className = "opt";
    vn.textContent = "<" + arg.value_name + ">";
    label.appendChild(vn);
  }
  field.appendChild(label);

  if (!arg.takes_value) {
    const row = document.createElement("div");
    row.className = "check-row";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.dataset.id = arg.id;
    input.setAttribute("aria-label", arg.id);
    input.addEventListener("change", () => { clearMissing(field); updateEquivalent(); });
    row.appendChild(input);
    if (arg.help) {
      const h = document.createElement("span");
      h.className = "help";
      h.textContent = arg.help;
      row.appendChild(h);
    }
    field.appendChild(row);
    return field;
  }

  const isMulti = !!arg.multi;
  const isFile = arg.value_name === "FILE" || (arg.id === "key-file" && arg.value_name === "FILE");
  let control;

  if (arg.possible && arg.possible.length && !isMulti) {
    const select = document.createElement("select");
    select.dataset.id = arg.id;
    select.addEventListener("change", () => { clearMissing(field); updateEquivalent(); });
    const blank = document.createElement("option");
    blank.value = "";
    blank.textContent = "— choose —";
    select.appendChild(blank);
    for (const pv of arg.possible) {
      const opt = document.createElement("option");
      opt.value = pv;
      opt.textContent = pv;
      select.appendChild(opt);
    }
    field.appendChild(select);
    control = select;
  } else if (isMulti) {
    const ta = document.createElement("textarea");
    ta.dataset.id = arg.id;
    ta.rows = 3;
    ta.spellcheck = false;
    ta.setAttribute("aria-label", arg.id);
    if (arg.default) ta.placeholder = "default: " + arg.default + "\n(" + t("onePerLine") + ")";
    else ta.placeholder = "(" + t("onePerLine") + ")";
    ta.addEventListener("input", () => { clearMissing(field); updateEquivalent(); });
    field.appendChild(ta);
    control = ta;
  } else {
    const input = document.createElement("input");
    input.type = "text";
    input.spellcheck = false;
    input.autocomplete = "off";
    input.dataset.id = arg.id;
    input.setAttribute("aria-label", arg.id);
    if (arg.default) input.placeholder = "default: " + arg.default;
    input.addEventListener("input", () => { clearMissing(field); updateEquivalent(); onFileFieldInput(arg, field, input); });
    field.appendChild(input);
    control = input;
  }

  // Native file picker + live file info for FILE arguments.
  if (isFile && !arg.positional) {
    const row = document.createElement("div");
    row.className = "field-row";
    control.parentNode.insertBefore(row, control);
    row.appendChild(control);

    const pick = document.createElement("button");
    pick.className = "mini";
    pick.textContent = arg.multi ? "＋" : (isOutputFile(path, arg) ? "💾" : "📂");
    pick.title = arg.multi ? t("pickFile") : (isOutputFile(path, arg) ? t("saveAs") : t("pickFile"));
    pick.addEventListener("click", async () => {
      try {
        if (arg.multi) {
          const paths = await invoke("pick_files", { title: t("pickFile"), filters: FILE_FILTERS });
          if (paths && paths.length) {
            const lines = control.value.split("\n").filter((l) => l.trim());
            for (const p of paths) if (!lines.includes(p)) lines.push(p);
            control.value = lines.join("\n");
            control.dispatchEvent(new Event("input", { bubbles: true }));
          }
        } else if (isOutputFile(path, arg)) {
          const p = await invoke("save_file", {
            title: t("saveAs"),
            defaultName: arg.default || (arg.id === "out" ? "output.json" : "erebusid-master.key"),
            filters: FILE_FILTERS,
          });
          if (p) { control.value = p; control.dispatchEvent(new Event("input", { bubbles: true })); }
        } else {
          const p = await invoke("pick_file", { title: t("pickFile"), filters: FILE_FILTERS });
          if (p) { control.value = p; control.dispatchEvent(new Event("input", { bubbles: true })); }
        }
      } catch (e) {
        toast(String(e), "bad");
      }
    });
    row.appendChild(pick);

    if (!arg.multi && !isOutputFile(path, arg)) {
      const chip = document.createElement("span");
      chip.className = "file-chip";
      chip.hidden = true;
      chip.addEventListener("click", () => previewFileChip(arg, control.value));
      field.appendChild(chip);
      field._fileChip = chip;
    }
  }

  if (arg.help) {
    const help = document.createElement("div");
    help.className = "help";
    help.textContent = arg.help;
    field.appendChild(help);
  }

  if (required && arg.takes_value && !arg.default) field.classList.add("missing");
  return field;
}

/* Live file info under FILE inputs: size + SHA-256 of the real file. */
const onFileFieldInput = debounce((arg, field, input) => {
  const chip = field._fileChip;
  if (!chip) return;
  const p = input.value.trim();
  if (!p) { chip.hidden = true; return; }
  invoke("file_info", { path: p, preview: false }).then((res) => {
    chip.hidden = false;
    chip.classList.remove("bad", "key-shape");
    if (!res.exists || !res.is_file) {
      chip.textContent = "✕ " + t("fMissing");
      chip.classList.add("bad");
      chip.title = res.hint || "";
      return;
    }
    if (res.looks_like_key) {
      chip.textContent = "⚿ " + t("fKeyShape");
      chip.classList.add("key-shape");
      chip.title = res.hint || "";
      return;
    }
    const kb = res.size_bytes < 1024 ? res.size_bytes + " B"
      : (res.size_bytes / 1024).toFixed(1) + " KB";
    chip.textContent = "ℹ " + t("fSize") + " " + kb + " · SHA-256 " + String(res.sha256 || "").slice(0, 16) + "…";
    chip.title = (res.sha256 || "") + " — " + t("fPreview");
  }).catch(() => { chip.hidden = true; });
}, 400);

async function previewFileChip(arg, p) {
  if (!p || !p.trim()) return;
  try {
    const res = await invoke("file_info", { path: p.trim(), preview: true });
    if (res.looks_like_key) { toast(res.hint || t("fKeyShape"), "bad"); return; }
    if (res.preview && res.preview.text) {
      let txt = res.preview.text;
      if (txt.length > 300) txt = txt.slice(0, 300) + " …";
      toast(t("fPreviewTitle") + ":\n" + txt, "ok");
    } else if (res.sha256) {
      toast("SHA-256: " + res.sha256, "ok");
    }
  } catch (e) {
    toast(String(e), "bad");
  }
}

function clearMissing(field) {
  field.classList.remove("missing");
  const note = field.querySelector(".req-note");
  if (note) note.remove();
}

function markMissing(field, arg) {
  field.classList.add("missing");
  if (!field.querySelector(".req-note")) {
    const note = document.createElement("div");
    note.className = "req-note";
    note.textContent = arg.id + " " + t("required");
    field.appendChild(note);
  }
}

/* Assemble the argv the user would have typed in a terminal. */
function buildArgv() {
  const argv = state.selected.path.slice();
  const missing = [];
  for (const el of document.querySelectorAll("#form [data-id]")) {
    const arg = findArg(el.dataset.id);
    if (!arg) continue;
    const field = el.closest(".field");
    if (arg.positional) {
      const v = el.value.trim();
      if (v) argv.push(v);
      else if (arg.required) { missing.push(field); markMissing(field, arg); }
    } else if (!arg.takes_value) {
      if (el.checked) argv.push("--" + arg.long);
    } else if (arg.multi) {
      const lines = el.value.split("\n").map((l) => l.trim()).filter((l) => l);
      if (lines.length) for (const line of lines) argv.push("--" + arg.long, line);
      else if (arg.required && !arg.default) { missing.push(field); markMissing(field, arg); }
    } else {
      const v = el.value.trim();
      if (v) argv.push("--" + arg.long, v);
      else if (arg.required && !arg.default) { missing.push(field); markMissing(field, arg); }
    }
  }
  if (missing.length) throw new Error(t("fillRequired"));
  return argv;
}

function findArg(id) {
  for (const a of state.selected.node.args || []) {
    if (a.id === id) return a;
  }
  return null;
}

function updateEquivalent() {
  const eq = document.getElementById("equivalent");
  if (!eq || !state.selected) return;
  let argv;
  try { argv = buildArgv(); } catch { argv = null; }
  if (!argv) { eq.textContent = "$ erebusid-cli — " + t("fillRequired"); return; }
  eq.textContent = "$ erebusid-cli " + argv.join(" ");
}

/* ------------------------------------------------------------------ */
/* execution + result rendering                                        */
/* ------------------------------------------------------------------ */

async function runCommand() {
  if (!state.selected) return;
  const run = document.getElementById("run");
  const result = document.getElementById("result");

  let argv;
  try {
    argv = buildArgv();
  } catch {
    toast(t("fillFirst"), "bad");
    return;
  }

  run.disabled = true;
  result.innerHTML = "";
  const pending = document.createElement("span");
  pending.className = "chip pending";
  pending.textContent = t("running");
  result.appendChild(pending);

  const t0 = performance.now();
  let res;
  try {
    res = await invoke("execute", { argv, keyFile: state.keyFile || null });
  } catch (e) {
    res = { ok: false, exit_code: 4, error: String(e), argv: ["erebusid-cli"].concat(argv) };
  }
  const roundtrip = Math.round(performance.now() - t0);

  run.disabled = false;
  recordRun(argv, res);
  renderResult(res, argv, roundtrip);
  pushHistory(argv, res.ok);

  // Playbook step: store the real envelope for later steps and offer Next.
  if (state.pb) {
    const step = state.pb.def.steps[state.pb.idx];
    if (step && step.kind === "command") {
      state.pb.env.res[step.id] = res;
      state.pb.env.argvs[step.id] = argv;
      const isLast = state.pb.idx >= state.pb.def.steps.length - 1;
      if (res.ok && !isLast) {
        const next = document.createElement("button");
        next.className = "primary";
        next.textContent = t("pbStep") + " " + (state.pb.idx + 2) + "/" + state.pb.def.steps.length + " →";
        next.addEventListener("click", () => {
          state.pb.idx += 1;
          renderPlaybookStep();
        });
        result.appendChild(next);
        const note = document.createElement("p");
        note.className = "muted";
        note.textContent = t("pbNextHint");
        result.appendChild(note);
      } else if (res.ok && isLast) {
        // Keep the real result on screen; advancing to the report is
        // explicit, never automatic.
        const finish = document.createElement("button");
        finish.className = "primary";
        finish.textContent = t("pbDone") + " →";
        finish.addEventListener("click", () => {
          state.pb.idx += 1;
          renderPlaybookStep();
        });
        result.appendChild(finish);
      }
    }
  }
}

/* Central hook: every real execution feeds the activity log and, for init,
 * the identity card. */
function recordRun(argv, res) {
  const entry = {
    at: nowLocal(),
    cmd: argv.join(" "),
    ok: !!res.ok,
    exit: typeof res.exit_code === "number" ? res.exit_code : null,
    ms: typeof res.duration_ms === "number" ? res.duration_ms : null,
    sha: res.sha256 || null,
    kind: res.error_kind || null,
  };
  state.log.push(entry);
  if (state.log.length > 200) state.log = state.log.slice(-200);
  localStorage.setItem(LS_KEYS.log, JSON.stringify(state.log));

  if (argv[0] === "init" && res.ok && res.value) {
    state.identity = { value: res.value, at: nowLocal() };
    localStorage.setItem(LS_KEYS.identity, JSON.stringify(state.identity));
  }
}

function exitMeaning(code) {
  const m = t("exitMeaning");
  return { 0: m.success, 1: m.usage, 2: m.crypto, 3: m.network, 4: m.internal }[code] || m.unknown;
}

function renderResult(res, argv, roundtrip) {
  state.lastResult = { res, argv };
  const result = document.getElementById("result");
  result.innerHTML = "";

  const meta = document.createElement("div");
  meta.className = "result-meta";

  const cls = res.exit_code === 0 ? "exit0" : res.exit_code === 1 ? "exit1" : "exit234";
  const chip = document.createElement("span");
  chip.className = "chip " + cls;
  chip.textContent =
    res.exit_code === 0
      ? "✓ " + exitMeaning(0) + " · exit 0"
      : "✕ exit " + res.exit_code + " (" + exitMeaning(res.exit_code) + ")";
  meta.appendChild(chip);

  if (res.error_kind) {
    const kind = document.createElement("span");
    kind.className = "chip kind";
    kind.textContent = res.error_kind;
    kind.title = "error taxonomy (ErebusIdError variant)";
    meta.appendChild(kind);
  }
  if (typeof res.duration_ms === "number") {
    const dur = document.createElement("span");
    dur.className = "chip kind";
    dur.textContent = res.duration_ms + " ms · roundtrip " + roundtrip + " ms";
    meta.appendChild(dur);
  }
  if (res.sha256) {
    const sha = document.createElement("span");
    sha.className = "chip kind report-sha";
    sha.textContent = "SHA-256 " + res.sha256.slice(0, 16) + "…";
    sha.title = res.sha256 + " — click to copy the full digest";
    sha.addEventListener("click", () => copyText(res.sha256, "SHA-256 " + t("copied")));
    meta.appendChild(sha);
  }
  result.appendChild(meta);

  if (res.help_text) {
    const pre = document.createElement("pre");
    pre.className = "help-view";
    pre.textContent = res.help_text;
    result.appendChild(pre);
    return;
  }

  if (!res.ok && res.error) {
    const box = document.createElement("div");
    box.className = "error-box";
    box.textContent = res.error;
    result.appendChild(box);
  }

  if (res.value !== undefined) {
    const toolbar = document.createElement("div");
    toolbar.className = "result-toolbar";

    const treeBtn = document.createElement("button");
    treeBtn.className = "mini";
    treeBtn.textContent = t("treeView");
    treeBtn.addEventListener("click", () => { state.resultView = "tree"; renderValue(); });
    toolbar.appendChild(treeBtn);

    const rawBtn = document.createElement("button");
    rawBtn.className = "mini";
    rawBtn.textContent = t("rawJson");
    rawBtn.addEventListener("click", () => { state.resultView = "raw"; renderValue(); });
    toolbar.appendChild(rawBtn);

    const copyJson = document.createElement("button");
    copyJson.className = "mini";
    copyJson.textContent = t("copyJson");
    copyJson.addEventListener("click", () => copyText(JSON.stringify(res.value, null, 2), t("copyJson")));
    toolbar.appendChild(copyJson);

    const copyCmd = document.createElement("button");
    copyCmd.className = "mini";
    copyCmd.textContent = t("copyCli");
    copyCmd.addEventListener("click", () => copyText("erebusid-cli " + argv.join(" "), t("copyCli")));
    toolbar.appendChild(copyCmd);

    const saveRep = document.createElement("button");
    saveRep.className = "mini";
    saveRep.textContent = "💾 " + t("saveReport");
    saveRep.addEventListener("click", async () => {
      try {
        const report = {
          at: nowLocal(),
          command: "erebusid-cli " + argv.join(" "),
          exit_code: res.exit_code,
          duration_ms: res.duration_ms,
          result_sha256: res.sha256 || null,
          error: res.error || null,
          value: res.value || null,
        };
        const p = await invoke("save_file", {
          title: t("saveReport"),
          defaultName: argv.join("_").replace(/[^a-z0-9_.-]/gi, "-").slice(0, 60) + ".json",
          filters: [{ name: "JSON", extensions: ["json"] }],
        });
        if (!p) { toast(t("saveReportFail"), "bad"); return; }
        const w = await invoke("write_text_file", { path: p, content: JSON.stringify(report, null, 2) });
        if (w.written) toast(t("reportSaved") + ": " + w.path + " (" + w.bytes + " B)", "ok");
        else toast(w.hint || "write failed", "bad");
      } catch (e) {
        toast(String(e), "bad");
      }
    });
    toolbar.appendChild(saveRep);

    result.appendChild(toolbar);

    const zone = document.createElement("div");
    zone.id = "value-zone";
    result.appendChild(zone);
    renderValue();
  }

  function renderValue() {
    const zone = document.getElementById("value-zone");
    if (!zone) return;
    zone.innerHTML = "";
    if (state.resultView === "raw") {
      const pre = document.createElement("pre");
      pre.className = "json-view";
      pre.textContent = JSON.stringify(res.value, null, 2);
      zone.appendChild(pre);
    } else {
      zone.appendChild(jsonTree(res.value, argv));
    }
  }
}

/* Collapsible JSON tree — primitives colorized, containers foldable, every
 * primitive carries a "use in another command" hook. */
function jsonTree(value, argv) {
  const root = document.createElement("div");
  root.className = "tree";
  const cmdLabel = argv && argv.length ? "erebusid-cli " + argv.join(" ") : "";
  root.appendChild(treeNode(null, value, 0, true, cmdLabel));
  return root;
}

function chainSourceLabel(key, cmdLabel) {
  return key
    ? key + (cmdLabel ? " (" + cmdLabel + ")" : "")
    : (cmdLabel || "");
}

function addUseButton(host, value, source) {
  // Only primitives can be piped into another command's field — a JSON
  // object dropped into a text field would be nonsense.
  if (value === null || typeof value === "object") return;
  const use = document.createElement("button");
  use.className = "t-use";
  use.textContent = "→";
  use.title = t("useValue");
  use.addEventListener("click", (e) => {
    e.stopPropagation();
    openChooser(value, source);
  });
  host.appendChild(use);
}

function treeNode(key, value, depth, isRoot, cmdLabel) {
  const isObj = value !== null && typeof value === "object";

  if (!isObj) {
    const line = document.createElement("div");
    line.className = "t-line";
    if (key !== null) {
      const k = document.createElement("span");
      k.className = "t-key";
      k.textContent = key + ": ";
      line.appendChild(k);
    }
    const v = document.createElement("span");
    if (value === null) v.className = "t-null";
    else if (typeof value === "number") v.className = "t-number";
    else if (typeof value === "boolean") v.className = "t-bool";
    else v.className = "t-string";
    v.textContent = typeof value === "string" ? JSON.stringify(value) : String(value);
    line.appendChild(v);
    if (value !== null && cmdLabel) {
      addUseButton(line, value, chainSourceLabel(key, cmdLabel));
    }
    return line;
  }

  const entries = Array.isArray(value)
    ? value.map((v, i) => [String(i), v])
    : Object.entries(value);

  const details = document.createElement("details");
  if (depth < 2 || isRoot) details.open = true;

  const summary = document.createElement("summary");
  if (key !== null) {
    const k = document.createElement("span");
    k.className = "t-key";
    k.textContent = key + ": ";
    summary.appendChild(k);
  }
  const kind = document.createElement("span");
  kind.textContent = Array.isArray(value) ? "[" + entries.length + "]" : "{" + entries.length + "}";
  summary.appendChild(kind);
  const count = document.createElement("span");
  count.className = "t-count";
  count.textContent = Array.isArray(value) ? " array" : " object";
  summary.appendChild(count);
  details.appendChild(summary);

  const childLabel = key !== null && cmdLabel ? key : cmdLabel;
  for (const [k, v] of entries) {
    details.appendChild(treeNode(k, v, depth + 1, false, childLabel));
  }
  return details;
}

/* ------------------------------------------------------------------ */
/* chain chooser — send a REAL value into another command's field       */
/* ------------------------------------------------------------------ */

function buildChainTargets() {
  state.chainTargets = [];
  for (const item of state.flat) {
    for (const a of item.node.args || []) {
      if (a.global || !a.takes_value || a.positional) continue;
      if (a.id === "json" || a.id === "help" || a.id === "version") continue;
      state.chainTargets.push({
        path: item.path,
        node: item.node,
        arg: a,
        label: (item.label || item.path.join(" ")) + " --" + a.long + " <" + (a.value_name || "v") + ">",
      });
    }
  }
}

function openChooser(value, source) {
  state.chooserValue = value;
  state.chooserSource = source || "";
  $("#chooser-value").textContent = "= " + JSON.stringify(value) + "\n← " + state.chooserSource;
  $("#chooser").hidden = false;
  const input = $("#chooser-input");
  input.value = "";
  state.chooserIndex = 0;
  renderChooser();
  input.focus();
}

function closeChooser() {
  $("#chooser").hidden = true;
}

function chooserMatches() {
  const q = $("#chooser-input").value.trim().toLowerCase();
  return state.chainTargets
    .filter((c) => !q || c.label.toLowerCase().includes(q))
    .slice(0, 60);
}

function renderChooser() {
  const host = $("#chooser-results");
  host.innerHTML = "";
  const matches = (state.chooserMatches = chooserMatches());
  state.chooserIndex = Math.min(state.chooserIndex, Math.max(0, matches.length - 1));
  if (!matches.length) {
    const none = document.createElement("div");
    none.className = "palette-empty";
    none.textContent = t("noMatch");
    host.appendChild(none);
    return;
  }
  matches.forEach((c, i) => {
    const btn = document.createElement("button");
    btn.className = "palette-item" + (i === state.chooserIndex ? " sel" : "");
    const path = document.createElement("span");
    path.className = "p-path";
    path.textContent = "--" + c.arg.long;
    const about = document.createElement("span");
    about.className = "p-about";
    about.textContent = "erebusid-cli " + c.path.join(" ") + " — " + (c.arg.help || "");
    btn.appendChild(path);
    btn.appendChild(about);
    btn.addEventListener("click", () => { closeChooser(); acceptChooserTarget(c); });
    host.appendChild(btn);
  });
}

function moveChooser(delta) {
  if (!state.chooserMatches.length) return;
  state.chooserIndex =
    (state.chooserIndex + delta + state.chooserMatches.length) % state.chooserMatches.length;
  $("#chooser-results")
    .querySelectorAll(".palette-item")
    .forEach((el, i) => el.classList.toggle("sel", i === state.chooserIndex));
}

function acceptChooser() {
  const c = state.chooserMatches[state.chooserIndex];
  if (c) { closeChooser(); acceptChooserTarget(c); }
}

function acceptChooserTarget(target) {
  openCommand(target.path, target.node, {
    argId: target.arg.id,
    value: state.chooserValue,
    source: state.chooserSource,
  });
  toast("← " + state.chooserSource + " → --" + target.arg.long, "ok");
}

/* ------------------------------------------------------------------ */
/* command palette (Ctrl+K)                                            */
/* ------------------------------------------------------------------ */

function openPalette() {
  $("#palette").hidden = false;
  const input = $("#palette-input");
  input.value = "";
  state.paletteIndex = 0;
  renderPalette();
  input.focus();
}

function closePalette() {
  $("#palette").hidden = true;
}

/* Subsequence fuzzy score — consecutive matches rank higher. */
function fuzzyScore(needle, haystack) {
  if (!needle) return 1;
  const n = needle.toLowerCase();
  const h = haystack.toLowerCase();
  let score = 0;
  let idx = 0;
  let streak = 0;
  for (const c of n) {
    const found = h.indexOf(c, idx);
    if (found === -1) return -1;
    streak = found === idx ? streak + 1 : 0;
    score += 10 + streak * 6 - Math.min(found - idx, 8);
    idx = found + 1;
  }
  if (h.startsWith(n)) score += 40;
  return score;
}

function renderPalette() {
  const q = $("#palette-input").value.trim();
  const host = $("#palette-results");
  host.innerHTML = "";

  state.paletteMatches = state.flat
    .map((item) => ({ item, score: fuzzyScore(q, item.label + " " + item.about) }))
    .filter((m) => m.score >= 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, 12);

  state.paletteIndex = 0;
  if (!state.paletteMatches.length) {
    const none = document.createElement("div");
    none.className = "palette-empty";
    none.textContent = t("noMatch") + " “" + q + "”";
    host.appendChild(none);
    return;
  }
  state.paletteMatches.forEach((m, i) => {
    const btn = document.createElement("button");
    btn.className = "palette-item" + (i === state.paletteIndex ? " sel" : "");
    const path = document.createElement("span");
    path.className = "p-path";
    path.textContent = m.item.label;
    const about = document.createElement("span");
    about.className = "p-about";
    about.textContent = m.item.about || "";
    btn.appendChild(path);
    btn.appendChild(about);
    btn.addEventListener("click", () => { closePalette(); openCommand(m.item.path, m.item.node); });
    host.appendChild(btn);
  });
}

function movePalette(delta) {
  if (!state.paletteMatches.length) return;
  state.paletteIndex =
    (state.paletteIndex + delta + state.paletteMatches.length) % state.paletteMatches.length;
  $("#palette-results")
    .querySelectorAll(".palette-item")
    .forEach((el, i) => el.classList.toggle("sel", i === state.paletteIndex));
}

function acceptPalette() {
  const m = state.paletteMatches[state.paletteIndex];
  if (!m) return;
  closePalette();
  openCommand(m.item.path, m.item.node);
}

/* ------------------------------------------------------------------ */
/* playbooks — guided multi-step workflows, every step REAL            */
/* ------------------------------------------------------------------ */

/* Step kinds:
 *   command  → a real CLI execution (form rendered, user presses Run)
 *   extract  → read_json_file from a REAL bundle file, write ONE entry to a
 *              user-chosen path (the attestor side needs single request files)
 *   savejson → write a REAL previous result to a user-chosen path
 *   note     → honest explanation card
 *
 * Step keys: key:"global" (global bar), keyInput:"<input id>" (preflight),
 *            null (no key file — the command does not need one).
 */

const PLAYBOOKS = [
  {
    id: "identity-create",
    title: { en: "Create an identity", fr: "Créer une identité" },
    desc: {
      en: "Algorithm 4.1 — generates a 32-byte master key (written with 0600 permissions) and the identity object (pk_master, id_commit). The identity card on the Home view is filled by this run's real output.",
      fr: "Algorithme 4.1 — génère une clé maîtresse de 32 octets (écrite avec les permissions 0600) et l'objet identité (pk_master, id_commit). La carte identité de l'accueil est remplie par la sortie réelle de cette exécution.",
    },
    notes: [{
      en: "Store this master key OFFLINE (hardware wallet or air-gapped cold storage, §10.4/§11). Whoever holds these 32 bytes holds the identity. The file must never reside on a networked machine.",
      fr: "Conservez cette clé maîtresse HORS LIGNE (portefeuille matériel ou stockage froid isolé, §10.4/§11). Qui détient ces 32 octets détient l'identité. Le fichier ne doit jamais résider sur une machine connectée.",
    }],
    autoRun: true,
    inputs: [
      { id: "keyfile", kind: "text", label: { en: "Master key file to WRITE", fr: "Fichier de clé maîtresse à ÉCRIRE" }, def: "erebusid-master.key" },
    ],
    steps: [
      { kind: "command", id: "init", path: ["init"], key: null,
        argv: (e) => ["--key-file", e.inputs.keyfile] },
    ],
  },
  {
    id: "sign-verify",
    title: { en: "Sign & verify a message", fr: "Signer et vérifier un message" },
    desc: {
      en: "Sign with the context key of a context (§3.2/§3.6), then verify the signature under the public key — step 2's fields are prefilled from step 1's REAL output.",
      fr: "Signe avec la clé de contexte d'un contexte (§3.2/§3.6), puis vérifie la signature sous la clé publique — les champs de l'étape 2 sont préremplis depuis la sortie RÉELLE de l'étape 1.",
    },
    autoRun: true,
    inputs: [
      { id: "key", kind: "text", label: { en: "Master key file (signer)", fr: "Fichier de clé maîtresse (signataire)" } },
      { id: "ctx", kind: "text", label: { en: "Context", fr: "Contexte" }, def: "erebus:demo:2027" },
      { id: "message", kind: "text", label: { en: "Message", fr: "Message" }, def: "ErebusID" },
    ],
    steps: [
      { kind: "command", id: "s1", path: ["sign", "sign"], keyInput: "key",
        argv: (e) => ["--ctx", e.inputs.ctx, "--message", e.inputs.message] },
      { kind: "command", id: "s2", path: ["sign", "verify"], key: null,
        argv: (e) => ["--pk", e.res.s1.value.pk, "--message", e.res.s1.value.message, "--sig", e.res.s1.value.sig] },
    ],
  },
  {
    id: "commit-verify",
    title: { en: "Commit & verify an opening", fr: "Engager et vérifier une ouverture" },
    desc: {
      en: "Pedersen commitment over G1 of BLS12-381 (§3.4): commit to an integer under randomness, then verify the opening (m, r) against the commitment.",
      fr: "Engagement de Pedersen sur G1 de BLS12-381 (§3.4) : engage un entier sous un aléa, puis vérifie l'ouverture (m, r) contre l'engagement.",
    },
    notes: [{
      en: "Never reuse randomness across commitments — the opening is a secret.",
      fr: "Ne réutilisez jamais l'aléa entre engagements — l'ouverture est un secret.",
    }],
    autoRun: true,
    inputs: [
      { id: "m", kind: "text", label: { en: "Committed value (integer)", fr: "Valeur engagée (entier)" }, def: "42" },
      { id: "r", kind: "text", label: { en: "Randomness (32-byte hex)", fr: "Aléa (32 octets hex)" } },
    ],
    steps: [
      { kind: "command", id: "c1", path: ["commit", "commit"], key: null,
        argv: (e) => ["--m", e.inputs.m, "--r", e.inputs.r] },
      { kind: "command", id: "c2", path: ["commit", "verify-commitment"], key: null,
        argv: (e) => ["--commitment", e.res.c1.value.commitment_uncompressed_hex, "--m", String(e.res.c1.value.m), "--r", e.inputs.r] },
    ],
  },
  {
    id: "nullifier",
    title: { en: "Derive a nullifier", fr: "Dériver un nullifier" },
    desc: {
      en: "One nullifier per (identity, context) — safe to publish: the registry stores nothing but these hashes (§3.3). Same identity + same context = same nullifier, always.",
      fr: "Un nullifier par (identité, contexte) — publication sûre : le registre ne conserve que ces hachés (§3.3). Même identité + même contexte = même nullifier, toujours.",
    },
    autoRun: true,
    inputs: [
      { id: "key", kind: "text", label: { en: "Master key file", fr: "Fichier de clé maîtresse" } },
      { id: "ctx", kind: "text", label: { en: "Context (e.g. a vote)", fr: "Contexte (ex. un vote)" }, def: "erebus:voting:2027-fr" },
    ],
    steps: [
      { kind: "command", id: "n1", path: ["keys", "nullifier"], keyInput: "key",
        argv: (e) => ["--ctx", e.inputs.ctx] },
    ],
  },
  {
    id: "context-key",
    title: { en: "Derive a context key to a file", fr: "Dériver une clé de contexte vers un fichier" },
    desc: {
      en: "Derive sk_ctx for a context and write it to a NEW file (0600) — EIP-0003 hardening: stdout lands in scrollback and logs, a file does not.",
      fr: "Dérive sk_ctx pour un contexte et l'écrit dans un NOUVEAU fichier (0600) — durcissement EIP-0003 : stdout finit dans les journaux, pas un fichier.",
    },
    autoRun: true,
    inputs: [
      { id: "key", kind: "text", label: { en: "Master key file", fr: "Fichier de clé maîtresse" } },
      { id: "ctx", kind: "text", label: { en: "Context", fr: "Contexte" }, def: "erebus:voting:2027-fr" },
      { id: "out", kind: "text", label: { en: "Output file (0600)", fr: "Fichier de sortie (0600)" }, def: "erebusid-context.key" },
    ],
    steps: [
      { kind: "command", id: "k1", path: ["keys", "context-key"], keyInput: "key",
        argv: (e) => ["--ctx", e.inputs.ctx, "--out", e.inputs.out] },
    ],
  },
  {
    id: "vouch",
    title: { en: "Vouching ceremony (3-of-5)", fr: "Cérémonie de parrainage (3 sur 5)" },
    desc: {
      en: "Algorithm 4.2, end to end: the candidate builds one signed request per attestor, each attestor verifies it is addressed to them and issues the attestation, and the final check requires at least 3 DISTINCT valid attestors for the same (pk_candidate, nonce).",
      fr: "Algorithme 4.2, de bout en bout : le candidat construit une requête signée par attestateur, chaque attestateur vérifie qu'elle lui est adressée et émet son attestation, et la vérification finale exige au moins 3 attestateurs DISTINCTS valides pour le même (pk_candidate, nonce).",
    },
    notes: [
      {
        en: "The out-of-band HUMAN check (§4.2) is part of this ceremony: each attestor must verify the candidate is a real, distinct human before signing. The playbook walks you through every step but never skips that check.",
        fr: "La vérification humaine HORS BANDE (§4.2) fait partie de la cérémonie : chaque attestateur doit vérifier que le candidat est un humain réel et distinct avant de signer. Le playbook vous guide étape par étape mais ne saute jamais cette vérification.",
      },
      {
        en: "For a trial you may play all roles on this machine (create 4 identities with the first playbook). In production these are different humans on different machines.",
        fr: "Pour un essai, vous pouvez jouer tous les rôles sur cette machine (créez 4 identités avec le premier playbook). En production, ce sont des humains différents sur des machines différentes.",
      },
    ],
    autoRun: false,
    guidedOnly: true,
    inputs: [
      { id: "candidateKey", kind: "text", label: { en: "Candidate master key file", fr: "Fichier de clé maîtresse du candidat" } },
      { id: "pk1", kind: "text", label: { en: "Attestor 1 public key (pk_master)", fr: "Clé publique attestateur 1 (pk_master)" } },
      { id: "pk2", kind: "text", label: { en: "Attestor 2 public key", fr: "Clé publique attestateur 2" } },
      { id: "pk3", kind: "text", label: { en: "Attestor 3 public key", fr: "Clé publique attestateur 3" } },
      { id: "bundle", kind: "text", label: { en: "Request bundle file (--out)", fr: "Fichier du paquet de requêtes (--out)" }, def: "erebusid-request-bundle.json" },
      { id: "attestorKey1", kind: "text", label: { en: "Attestor 1 master key file", fr: "Fichier de clé maîtresse attestateur 1" } },
      { id: "attestorKey2", kind: "text", label: { en: "Attestor 2 master key file", fr: "Fichier de clé maîtresse attestateur 2" } },
      { id: "attestorKey3", kind: "text", label: { en: "Attestor 3 master key file", fr: "Fichier de clé maîtresse attestateur 3" } },
    ],
    steps: [
      { kind: "command", id: "vreq", path: ["vouch", "vouch-request"], keyInput: "candidateKey",
        argv: (e) => ["--attestor", e.inputs.pk1, "--attestor", e.inputs.pk2, "--attestor", e.inputs.pk3, "--out", e.inputs.bundle] },
      { kind: "extract", id: "e0", index: 0, saveName: "erebusid-attestor-1-request.json",
        title: { en: "Materialize attestor 1 request", fr: "Matérialiser la requête de l'attestateur 1" } },
      { kind: "extract", id: "e1", index: 1, saveName: "erebusid-attestor-2-request.json",
        title: { en: "Materialize attestor 2 request", fr: "Matérialiser la requête de l'attestateur 2" } },
      { kind: "extract", id: "e2", index: 2, saveName: "erebusid-attestor-3-request.json",
        title: { en: "Materialize attestor 3 request", fr: "Matérialiser la requête de l'attestateur 3" } },
      { kind: "command", id: "a1", path: ["vouch", "vouch"], keyInput: "attestorKey1",
        argv: (e) => ["--request", e.art.e0] },
      { kind: "command", id: "a2", path: ["vouch", "vouch"], keyInput: "attestorKey2",
        argv: (e) => ["--request", e.art.e1] },
      { kind: "command", id: "a3", path: ["vouch", "vouch"], keyInput: "attestorKey3",
        argv: (e) => ["--request", e.art.e2] },
      { kind: "savejson", id: "s0", from: "a1", saveName: "erebusid-attestor-1-attestation.json",
        title: { en: "Save attestation 1 to a file", fr: "Enregistrer l'attestation 1 dans un fichier" } },
      { kind: "savejson", id: "s1", from: "a2", saveName: "erebusid-attestor-2-attestation.json",
        title: { en: "Save attestation 2 to a file", fr: "Enregistrer l'attestation 2 dans un fichier" } },
      { kind: "savejson", id: "s2", from: "a3", saveName: "erebusid-attestor-3-attestation.json",
        title: { en: "Save attestation 3 to a file", fr: "Enregistrer l'attestation 3 dans un fichier" } },
      { kind: "command", id: "f", path: ["vouch", "verify-vouching"], key: null,
        argv: (e) => ["--request", e.art.e0, "--attestation", e.art.s0, "--attestation", e.art.s1, "--attestation", e.art.s2] },
    ],
  },
];

function playbookById(id) {
  return PLAYBOOKS.find((p) => p.id === id) || null;
}

/* Playbook list (entry view). */
function renderPlaybookList() {
  state.view = { kind: "playbook-list" };
  state.selected = null;
  $panel.innerHTML = "";
  const wrap = document.createElement("div");
  wrap.className = "playbook-intro";
  const h = document.createElement("h1");
  h.textContent = t("pbTitle");
  wrap.appendChild(h);
  const p = document.createElement("p");
  p.className = "desc";
  p.textContent = t("pbIntro");
  wrap.appendChild(p);
  for (const pb of PLAYBOOKS) {
    const card = document.createElement("div");
    card.className = "card";
    card.style.maxWidth = "860px";
    const h3 = document.createElement("h3");
    h3.textContent = pb.title[state.lang] || pb.title.en;
    card.appendChild(h3);
    const d = document.createElement("p");
    d.className = "muted";
    d.textContent = pb.desc[state.lang] || pb.desc.en;
    card.appendChild(d);
    const btn = document.createElement("button");
    btn.className = "primary";
    btn.textContent = t("pbOpen");
    btn.addEventListener("click", () => renderPlaybookIntro(pb.id));
    card.appendChild(btn);
    wrap.appendChild(card);
  }
  $panel.appendChild(wrap);
}

/* Playbook preflight: description, honest notes, one-time inputs. */
function renderPlaybookIntro(id) {
  state.view = { kind: "playbook", id };
  const def = playbookById(id);
  if (!def) return;
  state.selected = null;
  $panel.innerHTML = "";

  const wrap = document.createElement("div");
  wrap.className = "playbook-intro";

  const h = document.createElement("h1");
  h.textContent = def.title[state.lang] || def.title.en;
  wrap.appendChild(h);

  const d = document.createElement("p");
  d.className = "desc";
  d.textContent = def.desc[state.lang] || def.desc.en;
  wrap.appendChild(d);

  for (const n of def.notes || []) {
    const note = document.createElement("div");
    note.className = "playbook-note honest";
    note.textContent = n[state.lang] || n.en;
    wrap.appendChild(note);
  }

  const form = document.createElement("div");
  form.id = "pb-preflight";
  const legend = document.createElement("h3");
  legend.textContent = t("pbPreflight");
  form.appendChild(legend);

  for (const input of def.inputs) {
    const field = document.createElement("div");
    field.className = "field";
    field.dataset.input = input.id;
    const label = document.createElement("label");
    const flag = document.createElement("span");
    flag.className = "flag";
    flag.textContent = input.kind === "text" && /key/i.test(input.id) ? "⚿ " : "";
    label.appendChild(flag);
    label.appendChild(document.createTextNode(input.label[state.lang] || input.label.en));
    field.appendChild(label);
    const el = document.createElement("input");
    el.type = "text";
    el.spellcheck = false;
    el.autocomplete = "off";
    el.dataset.inputId = input.id;
    if (input.def) el.placeholder = "default: " + input.def;
    field.appendChild(el);
    form.appendChild(field);
  }
  wrap.appendChild(form);

  const actions = document.createElement("div");
  actions.className = "playbook-actions";

  const start = document.createElement("button");
  start.className = "primary";
  start.textContent = "▶ " + t("pbStart");
  start.addEventListener("click", () => startPlaybook(def, false));
  actions.appendChild(start);

  if (def.autoRun) {
    const all = document.createElement("button");
    all.className = "ghost";
    all.textContent = "⚡ " + t("pbRunAll");
    all.addEventListener("click", () => startPlaybook(def, true));
    actions.appendChild(all);
  } else {
    const guided = document.createElement("span");
    guided.className = "muted";
    guided.textContent = t("pbGuidedOnly");
    actions.appendChild(guided);
  }
  wrap.appendChild(actions);

  $panel.appendChild(wrap);
}

function collectPreflightInputs(def) {
  const inputs = {};
  for (const input of def.inputs) {
    const el = document.querySelector('#pb-preflight [data-input-id="' + input.id + '"]');
    inputs[input.id] = el ? el.value.trim() : (input.def || "");
    if (!inputs[input.id] && input.def) inputs[input.id] = input.def;
  }
  return inputs;
}

function startPlaybook(def, auto) {
  state.pb = {
    def,
    idx: 0,
    auto,
    artifacts: [],   // human lines for the final report
    env: { inputs: collectPreflightInputs(def), res: {}, argvs: {}, art: {} },
  };
  renderPlaybookStep();
}

function pbBanner() {
  const def = state.pb.def;
  const banner = document.createElement("div");
  banner.className = "pb-banner";
  const left = document.createElement("div");
  const title = document.createElement("div");
  title.className = "pb-title";
  title.textContent = "◆ " + (def.title[state.lang] || def.title.en);
  left.appendChild(title);
  const step = document.createElement("div");
  step.className = "pb-step";
  step.textContent = t("pbStep") + " " + Math.min(state.pb.idx + 1, def.steps.length) + " " + t("pbOf") + " " + def.steps.length;
  left.appendChild(step);
  banner.appendChild(left);

  const btns = document.createElement("div");
  btns.className = "pb-btns";
  const quit = document.createElement("button");
  quit.className = "ghost small";
  quit.textContent = t("pbQuit");
  quit.addEventListener("click", () => { state.pb = null; renderPlaybookIntro(def.id); });
  btns.appendChild(quit);
  const abort = document.createElement("button");
  abort.className = "ghost small";
  abort.textContent = t("pbAbort");
  abort.addEventListener("click", () => { state.pb = null; renderHome(); });
  btns.appendChild(abort);
  banner.appendChild(btns);
  return banner;
}

/* The guided-run step renderer. */
function renderPlaybookStep() {
  if (!state.pb) return;
  const def = state.pb.def;
  state.view = { kind: "playbook-run" };

  if (state.pb.finished || state.pb.idx >= def.steps.length) {
    renderPlaybookReport();
    return;
  }

  const step = def.steps[state.pb.idx];
  $panel.innerHTML = "";
  // For command steps openCommand() rebuilds the whole panel; the banner is
  // inserted AFTER it (at the top), never before (it would be wiped).
  const bannerForLater = pbBanner();

  if (step.kind === "note") {
    $panel.appendChild(bannerForLater);
    const note = document.createElement("div");
    note.className = "pb-step-note";
    note.textContent = (step.text[state.lang] || step.text.en);
    $panel.appendChild(note);
    addPbNext(note, true);
    return;
  }

  if (step.kind === "extract") {
    $panel.appendChild(bannerForLater);
    const card = document.createElement("div");
    card.className = "pb-step-note";
    card.textContent = (step.title[state.lang] || step.title.en) + " — " + t("pbExtractNote");
    $panel.appendChild(card);

    const btn = document.createElement("button");
    btn.className = "primary";
    btn.textContent = "📂 " + t("pbPickSave");
    btn.addEventListener("click", async () => {
      try {
        // Bundle path = the real --out value the vreq step ran with.
        const bundlePath = resolveFlagValue("vreq", "out");
        if (!bundlePath) { toast(t("fillRequired") + " (--out)", "bad"); return; }
        const pointer = "/requests/" + step.index;
        const rd = await invoke("read_json_file", { path: bundlePath, pointer });
        if (!rd.ok) { toast(rd.error, "bad"); return; }
        const p = await invoke("save_file", {
          title: t("saveAs"),
          defaultName: step.saveName,
          filters: [{ name: "JSON", extensions: ["json"] }],
        });
        if (!p) { toast(t("saveReportFail"), "bad"); return; }
        const w = await invoke("write_text_file", {
          path: p,
          content: JSON.stringify(rd.value, null, 2),
        });
        if (!w.written) { toast(w.hint || "write failed", "bad"); return; }
        state.pb.env.art[step.id] = p;
        state.pb.artifacts.push({ id: step.id, path: p });
        toast(t("pbExtracted") + ": " + p, "ok");
        btn.disabled = true;
        addPbNext(card, true);
      } catch (e) {
        toast(String(e), "bad");
      }
    });
    $panel.appendChild(btn);
    const hint = document.createElement("p");
    hint.className = "muted";
    hint.textContent = "read_json_file " + "-- " + t("pbArtifact") + ": " + step.saveName;
    $panel.appendChild(hint);
    return;
  }

  if (step.kind === "savejson") {
    $panel.appendChild(bannerForLater);
    const card = document.createElement("div");
    card.className = "pb-step-note";
    card.textContent = (step.title[state.lang] || step.title.en) + " — " + t("pbSaveAtt");
    $panel.appendChild(card);

    const btn = document.createElement("button");
    btn.className = "primary";
    btn.textContent = "💾 " + t("pbPickSave");
    btn.addEventListener("click", async () => {
      try {
        const res = state.pb.env.res[step.from];
        if (!res || !res.ok) { toast(t("fillRequired"), "bad"); return; }
        const p = await invoke("save_file", {
          title: t("saveAs"),
          defaultName: step.saveName,
          filters: [{ name: "JSON", extensions: ["json"] }],
        });
        if (!p) { toast(t("saveReportFail"), "bad"); return; }
        const w = await invoke("write_text_file", {
          path: p,
          content: JSON.stringify(res.value, null, 2),
        });
        if (!w.written) { toast(w.hint || "write failed", "bad"); return; }
        state.pb.env.art[step.id] = p;
        state.pb.artifacts.push({ id: step.id, path: p });
        toast(t("reportSaved") + ": " + p, "ok");
        btn.disabled = true;
        addPbNext(card, true);
      } catch (e) {
        toast(String(e), "bad");
      }
    });
    $panel.appendChild(btn);
    return;
  }

  // kind === "command": open the real form, prefilled from the step builder.
  const node = findNode(step.path);
  if (!node) { toast("missing command: " + step.path.join(" "), "bad"); state.pb = null; return; }

  // Resolve the key file for this step BEFORE building argv so the global
  // bar reflects it (and runCommand passes the right path).
  if (step.keyInput) {
    state.keyFile = state.pb.env.inputs[step.keyInput] || state.keyFile;
    $("#keyfile").value = state.keyFile;
    validateKeyFile();
  } else if (step.key === "global") {
    // keep the global bar as-is
  }

  let prefill = null;
  let builderError = null;
  try {
    const flags = step.argv(state.pb.env);
    prefill = flagsToPrefill(node, flags);
  } catch (e) {
    builderError = e;
  }

  openCommand(step.path, node, prefill);
  $panel.insertBefore(bannerForLater, $panel.firstChild);
  const run = document.getElementById("run");
  if (run) run.textContent = t("runStep") + " (" + (state.pb.idx + 1) + "/" + def.steps.length + ")";

  if (builderError) {
    const box = document.createElement("div");
    box.className = "error-box";
    box.textContent = String(builderError);
    $panel.appendChild(box);
  }
}

/* Convert a flags array (["--ctx","x",...]) into a prefill map.
 * Repeated flags (--attestor a --attestor b) accumulate into arrays. */
function flagsToPrefill(node, flags) {
  const prefill = {};
  for (let i = 0; i < flags.length; i++) {
    const tok = flags[i];
    if (typeof tok === "string" && tok.startsWith("--")) {
      const long = tok.slice(2);
      const arg = (node.args || []).find((a) => a.long === long);
      if (!arg) continue;
      const value = flags[i + 1];
      if (value !== undefined && !String(value).startsWith("--")) {
        if (arg.multi) {
          if (!Array.isArray(prefill[arg.id])) prefill[arg.id] = [];
          prefill[arg.id].push(String(value));
        } else {
          prefill[arg.id] = String(value);
        }
        i++;
      } else {
        prefill[arg.id] = true; // bare flag
      }
    }
  }
  return prefill;
}

/* The --out value a previous command step actually ran with. */
function resolveFlagValue(stepId, flag) {
  const argv = state.pb.env.argvs[stepId];
  if (!argv) return null;
  const i = argv.indexOf("--" + flag);
  if (i === -1 || i + 1 >= argv.length) return null;
  return argv[i + 1];
}

function addPbNext(host, enabled) {
  if (!enabled) return;
  const isLast = state.pb.idx >= state.pb.def.steps.length - 1;
  const next = document.createElement("button");
  next.className = "primary";
  next.style.marginLeft = "10px";
  next.textContent = isLast ? t("pbDone") + " →" : t("pbStep") + " " + (state.pb.idx + 2) + "/" + state.pb.def.steps.length + " →";
  next.addEventListener("click", () => {
    state.pb.idx += 1;
    renderPlaybookStep();
  });
  host.appendChild(next);
}

/* Final playbook report — every step, real outcomes only. */
function renderPlaybookReport() {
  const def = state.pb.def;
  $panel.innerHTML = "";
  $panel.appendChild(pbBanner());

  const wrap = document.createElement("div");
  wrap.className = "pb-report";
  const h = document.createElement("h2");
  h.textContent = t("pbDone");
  wrap.appendChild(h);
  const p = document.createElement("p");
  p.className = "muted";
  p.textContent = t("pbAllSteps");
  wrap.appendChild(p);

  const table = document.createElement("table");
  for (const step of def.steps) {
    const tr = document.createElement("tr");
    if (state.pb.env.res[step.id] && state.pb.env.res[step.id].ok) tr.className = "ok";
    const td = document.createElement("td");
    td.textContent = step.kind === "command" ? (step.id + " — " + step.path.join(" "))
      : (step.id + " (" + step.kind + ")");
    tr.appendChild(td);
    const td2 = document.createElement("td");
    const res = state.pb.env.res[step.id];
    if (res) {
      td2.textContent = (res.ok ? "exit 0" : "exit " + res.exit_code) +
        (typeof res.duration_ms === "number" ? " · " + res.duration_ms + " ms" : "") +
        (res.sha256 ? " · sha256 " + res.sha256.slice(0, 12) + "…" : "");
    } else if (state.pb.env.art[step.id]) {
      td2.textContent = state.pb.env.art[step.id];
    } else {
      td2.textContent = "—";
    }
    tr.appendChild(td2);
    table.appendChild(tr);
  }
  wrap.appendChild(table);

  const save = document.createElement("button");
  save.className = "primary";
  save.style.marginTop = "14px";
  save.textContent = "💾 " + t("saveReport");
  save.addEventListener("click", async () => {
    try {
      const report = {
        at: nowLocal(),
        playbook: def.id,
        steps: def.steps.map((s) => ({
          id: s.id, kind: s.kind,
          result: state.pb.env.res[s.id] || null,
          artifact: state.pb.env.art[s.id] || null,
        })),
      };
      const p = await invoke("save_file", {
        title: t("saveReport"),
        defaultName: "erebusid-playbook-" + def.id + ".json",
        filters: [{ name: "JSON", extensions: ["json"] }],
      });
      if (!p) { toast(t("saveReportFail"), "bad"); return; }
      const w = await invoke("write_text_file", { path: p, content: JSON.stringify(report, null, 2) });
      if (w.written) toast(t("reportSaved") + ": " + w.path, "ok");
      else toast(w.hint || "write failed", "bad");
    } catch (e) {
      toast(String(e), "bad");
    }
  });
  wrap.appendChild(save);

  const again = document.createElement("button");
  again.className = "ghost";
  again.style.marginLeft = "10px";
  again.textContent = t("pbRestart");
  again.addEventListener("click", () => { state.pb = null; renderPlaybookIntro(def.id); });
  wrap.appendChild(again);

  $panel.appendChild(wrap);
  state.pb.finished = true;  // kept for i18n re-render; Restart/Abort clear it
}

/* ------------------------------------------------------------------ */
/* activity log                                                        */
/* ------------------------------------------------------------------ */

function renderLog() {
  state.view = { kind: "log" };
  state.selected = null;
  setActiveNav(null);
  $panel.innerHTML = "";

  const wrap = document.createElement("div");
  wrap.className = "log-view";
  const h = document.createElement("h1");
  h.textContent = t("logTitle");
  wrap.appendChild(h);
  const p = document.createElement("p");
  p.className = "muted";
  p.textContent = t("logIntro");
  wrap.appendChild(p);

  const head = document.createElement("div");
  head.className = "log-head";
  const exportBtn = document.createElement("button");
  exportBtn.className = "mini";
  exportBtn.textContent = "💾 " + t("logExport");
  exportBtn.addEventListener("click", exportLog);
  head.appendChild(exportBtn);
  const clearBtn = document.createElement("button");
  clearBtn.className = "mini";
  clearBtn.textContent = "🗑 " + t("logClear");
  clearBtn.addEventListener("click", () => {
    if (confirm(t("confirmClear"))) {
      state.log = [];
      localStorage.setItem(LS_KEYS.log, "[]");
      renderLog();
    }
  });
  head.appendChild(clearBtn);
  wrap.appendChild(head);

  if (!state.log.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = t("logEmpty");
    wrap.appendChild(empty);
    $panel.appendChild(wrap);
    return;
  }

  const tableWrap = document.createElement("div");
  tableWrap.className = "log-table";
  const table = document.createElement("table");
  const thead = document.createElement("tr");
  for (const key of ["logTime", "logCommand", "logExit", "logMs", "logSha"]) {
    const th = document.createElement("th");
    th.textContent = t(key);
    thead.appendChild(th);
  }
  table.appendChild(thead);
  for (const entry of state.log.slice().reverse()) {
    const tr = document.createElement("tr");
    const tdT = document.createElement("td");
    tdT.textContent = entry.at;
    tr.appendChild(tdT);
    const tdC = document.createElement("td");
    tdC.textContent = entry.cmd;
    tr.appendChild(tdC);
    const tdE = document.createElement("td");
    tdE.textContent = entry.exit === null ? "?" : String(entry.exit);
    tdE.className = entry.exit === 0 ? "log-exit0" : entry.exit === 1 ? "log-exit1" : "log-exit234";
    tr.appendChild(tdE);
    const tdM = document.createElement("td");
    tdM.textContent = entry.ms === null ? "?" : String(entry.ms);
    tr.appendChild(tdM);
    const tdS = document.createElement("td");
    tdS.textContent = entry.sha || "—";
    tr.appendChild(tdS);
    table.appendChild(tr);
  }
  tableWrap.appendChild(table);
  wrap.appendChild(tableWrap);
  $panel.appendChild(wrap);

  // A sidebar entry for the log (not persisted as active nav).
  const logBtn = document.createElement("button");
  logBtn.className = "ghost";
  logBtn.textContent = t("aboutBtn");
  logBtn.style.marginTop = "14px";
  logBtn.addEventListener("click", renderAbout);
  wrap.appendChild(logBtn);
}

async function exportLog() {
  try {
    const p = await invoke("save_file", {
      title: t("logExport"),
      defaultName: "erebusid-activity-log.json",
      filters: [{ name: "JSON", extensions: ["json"] }],
    });
    if (!p) { toast(t("saveReportFail"), "bad"); return; }
    const w = await invoke("write_text_file", { path: p, content: JSON.stringify(state.log, null, 2) });
    if (w.written) toast(t("reportSaved") + ": " + w.path, "ok");
    else toast(w.hint || "write failed", "bad");
  } catch (e) {
    toast(String(e), "bad");
  }
}

/* ------------------------------------------------------------------ */
/* history (persisted, local)                                          */
/* ------------------------------------------------------------------ */

function pushHistory(argv, ok) {
  state.history.unshift({
    argv,
    ok: !!ok,
    at: new Date().toISOString(),
  });
  state.history = state.history.slice(0, 20);
  localStorage.setItem(LS_KEYS.history, JSON.stringify(state.history));
  renderHistory();
}

function renderHistory() {
  const wrap = document.getElementById("history-wrap");
  const host = document.getElementById("history");
  host.innerHTML = "";
  const title = wrap.querySelector("summary");
  if (title) title.textContent = t("recent");
  if (!state.history.length) { wrap.hidden = true; return; }
  wrap.hidden = false;

  for (const item of state.history.slice(0, 8)) {
    const b = document.createElement("button");
    b.className = "history-item";
    b.title = "erebusid-cli " + item.argv.join(" ");
    const mark = document.createElement("span");
    mark.className = item.ok ? "h-ok" : "h-bad";
    mark.textContent = item.ok ? "● " : "✕ ";
    b.appendChild(mark);
    b.appendChild(document.createTextNode(item.argv.join(" ")));
    b.addEventListener("click", () => reopenFromArgv(item.argv));
    host.appendChild(b);
  }
}

/* Reload a history entry: navigate to its command node and refill fields. */
function reopenFromArgv(fullArgv) {
  // fullArgv includes the leading "erebusid-cli".
  const rest = fullArgv.slice(1);
  let path = [];
  let node = state.tree;
  for (const seg of rest) {
    const next = (node.subcommands || []).find((s) => s.name === seg);
    if (!next) break;
    node = next;
    path.push(seg);
  }
  if (!path.length || !node.args) { toast(t("cannotReplay"), "bad"); return; }

  openCommand(path, node);
  const flags = rest.slice(path.length);
  for (let i = 0; i < flags.length; i++) {
    const tok = flags[i];
    if (tok.startsWith("--")) {
      const long = tok.slice(2);
      const arg = (node.args || []).find((a) => a.long === long);
      if (!arg) continue;
      const el = document.querySelector('#form [data-id="' + arg.id + '"]');
      if (!el) continue;
      if (!arg.takes_value) {
        el.checked = true;
        el.dispatchEvent(new Event("change"));
      } else {
        const value = flags[i + 1];
        if (value !== undefined && !value.startsWith("--")) {
          el.value = value;
          el.dispatchEvent(new Event("input"));
          i++;
        }
      }
    } else {
      const arg = (node.args || []).find(
        (a) => a.positional && !document.querySelector('#form [data-id="' + a.id + '"]').value
      );
      if (arg) {
        const el = document.querySelector('#form [data-id="' + arg.id + '"]');
        el.value = tok;
        el.dispatchEvent(new Event("input"));
      }
    }
  }
}

/* ------------------------------------------------------------------ */
/* about                                                               */
/* ------------------------------------------------------------------ */

function renderAbout() {
  state.view = { kind: "about" };
  state.selected = null;
  setActiveNav(null);
  $panel.innerHTML = "";

  const about = document.createElement("div");
  about.className = "about";
  const guiV = state.versions ? state.versions.gui : "?";
  const cliV = state.versions ? state.versions.cli : "?";

  about.innerHTML = `
    <h1>${escapeHtml(t("aboutH1"))}</h1>
    <p class="muted">${escapeHtml(t("aboutMuted").replace("{gui}", guiV).replace("{cli}", cliV))}</p>

    <section>
      <h2>${escapeHtml(t("aboutEngine"))}</h2>
      <p>${t("aboutEngineP")}</p>
    </section>

    <section>
      <h2>${escapeHtml(t("aboutExit"))}</h2>
      <table>
        <tr><th>Code</th><th></th></tr>
        <tr><td>0</td><td>${escapeHtml(t("aboutExit0"))}</td></tr>
        <tr><td>1</td><td>${escapeHtml(t("aboutExit1"))}</td></tr>
        <tr><td>2</td><td>${escapeHtml(t("aboutExit2"))}</td></tr>
        <tr><td>3</td><td>${escapeHtml(t("aboutExit3"))}</td></tr>
        <tr><td>4</td><td>${escapeHtml(t("aboutExit4"))}</td></tr>
      </table>
    </section>

    <section>
      <h2>${escapeHtml(t("aboutPrivacy"))}</h2>
      <p>${t("aboutPrivacyP")}</p>
    </section>

    <section>
      <h2>${escapeHtml(t("aboutSecret"))}</h2>
      <p>${t("aboutSecretP")}</p>
    </section>`;
  $panel.appendChild(about);
}

/* ------------------------------------------------------------------ */
/* go                                                                  */
/* ------------------------------------------------------------------ */

boot();
