# Test vectors v1.1 — ErebusID (paramètres de cérémonie)

Ce jeu publie les **paramètres Groth16 issus de l'exécution du protocole de
production** (`ceremony-kit/PROTOCOL.md`, §3.2/§10.4) du **2026-12-30**, avec
un **beacon EXTERNE drand** (League of Entropy) dont le round a été **fixé
AVANT toute contribution**.

## Honnêteté (normative — ne pas affaiblir)

Les clés ci-dessous viennent d'une **exécution à un seul acteur sur une seule
machine** du protocole de production : le coordinateur et les parties A/B/C
sont le même opérateur (isolation par processus, entropie CSPRNG fraîche par
contribution, jamais loggée). **La garantie de confiance DISTRIBUÉE d'une
véritable cérémonie multi-parties n'est PAS acquise.** Ce que ce jeu prouve :

* le protocole de production s'exécute de bout en bout, à l'échelle complète
  (3 tailles ptau : 2^10/2^15/2^16 ; 6 circuits) ;
* chaque contribution est liée par hash à la précédente via des attestations
  publiées (`ceremony-kit/run-2026-12-30/`) ;
* le beacon final est une valeur EXTERNE (round drand 6772619, signature
  collectée depuis deux sources indépendantes, comparaison octet à octet) ;
* chaque zkey final vérifie cryptographiquement (`snarkjs zkey verify`)
  contre le r1cs reconstruit et le ptau de phase 1 ;
* chaque preuve de démo se vérifie **en Rust pur** (`ceremony_vectors.rs`)
  sous ces paramètres exacts.

Tant que trois parties physiquement indépendantes n'exécutent pas le kit
(checklist `CEREMONY-STATUS.md`), la ligne honnête reste : « paramètres d'une
exécution mono-machine du protocole de production ; aucune promesse de
sécurité ne repose sur ces clés ».

## Contenu

| fichier | contenu |
|---|---|
| `<circuit>_vkey.json` | clé de vérification exportée du zkey final de cérémonie (6 circuits) |
| `<circuit>_proof.json` / `<circuit>_public.json` | preuve de démo RÉELLE sous ces paramètres exacts (witness généré par `scripts/zk_demo_inputs.py`, référence Python indépendante) |
| `ceremony_transcript.json` | beacon (round, signature 192 hex, sha256 de la signature, chaîne), chaînes complètes par circuit (r1cs / ptau / zkeys A→B→C / final, tous hashés), note d'honnêteté, provenance des witnesses |
| `manifest.json` | SHA-256 de chaque fichier de ce répertoire |
| `generator/make_v11.py` | le générateur — recopie tel quel depuis le répertoire de cérémonie, aucun nombre inventé |

Les vecteurs **v1.0 restent NORMATIFS** et ne sont pas dupliqués ici
(§8.3 : conformité = passer les deux jeux).

## Beacon

Le round drand `6772619` (chaîne `8990e7a9…`, 30 s) a été publié dans
`beacon/beacon-plan.txt` **avant** la première contribution ; sa signature a
été collectée depuis `drand.cloudflare.com` et `api.drand.sh` (sources
indépendantes, concordance octet pour octet) et sert d'entrée snarkjs pour
**tous** les beacons (phase 1 et phase 2). La vérification BLS contre la clé
de groupe drand est l'étape de chaque partie (`drand util verify`,
PROTOCOL.md §4) — le kit ne prétend pas la réimplémenter.
