# TRANSCRIPT — exécution du protocole de production (2026-12-30)

**Statut honnête (normatif)** : les QUATRE rôles (coordinateur + Parties A/B/C) ont été joués par **un seul acteur sur une seule machine**, avec isolation par processus et entropie CSPRNG fraîche à chaque contribution (jamais loggée, détruite avec le processus). **La garantie de confiance DISTRIBUÉE d'une cérémonie multi-parties réelle n'est PAS acquise par cette exécution.** Ce transcript prouve que la procédure de production (`ceremony-kit/PROTOCOL.md`, §3.2/§10.4) s'exécute de bout en bout à l'échelle complète, avec un beacon EXTERNE que l'acteur ne contrôlait pas au moment des contributions, chaque maillon lié par hash et vérifié.

| élément | valeur |
|---|---|
| protocole | `ceremony-kit/PROTOCOL.md` (§3.2/§10.4) |
| date | 2026-12-30 |
| beacon | drand, League of Entropy, round **6772619** |
| signature (entrée snarkjs, 192 hex) | `ad6decea84bd91a0a489487b7c38cbf3…` |
| sha256(signature) | `8548bbda833d5148b1143300302d99531a9ff97f539fd1fdf54b8dc8031b2a1c` |
| sources | `https://drand.cloudflare.com/public/6772619` + `https://api.drand.sh/8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce/public/6772619` (concordance octet à octet) |
| échelle | 3 chaînes ptau (2^10, 2^15, 2^16) + 6 circuits, setup → A → B → C → beacon → verify chacun |
| attestations publiées | 27 |

## Ordre temporel (le beacon était fixé avant toute contribution)

- [2026-12-30T04:56:23Z] == BEACON ROUND FIXÉ AVANT TOUTE CONTRIBUTION : 6772619 ==
- [2026-12-30T04:56:23Z] ######## PHASE 1 — pot10 ########
- [2026-12-30T04:56:35Z] ######## pot10 : chaîne A→B→C complète ########
- [2026-12-30T04:56:35Z] ######## PHASE 1 — pot15 ########
- [2026-12-30T05:01:29Z] ######## pot15 : chaîne A→B→C complète ########
- [2026-12-30T05:01:29Z] ######## PHASE 1 — pot16 ########
- [2026-12-30T05:11:18Z] ######## pot16 : chaîne A→B→C complète ########

Le plan du beacon (`beacon/beacon-plan.txt`) fixe `BEACON_ROUND=6772619` AVANT la première contribution — personne, acteur compris, ne pouvait connaître la valeur du round au moment de contribuer.

## Chaînes de phase 1 (hash publiés)

### pot10

| maillon | sha256 |
|---|---|
| pot10_0000.ptau | `9096c1886d3d0947…1a3902dc` |
| pot10_party-a.ptau | `6644abc8c5f71241…8b9254a7` |
| pot10_party-b.ptau | `2c98cdcb231f43ab…904d5753` |
| pot10_party-c.ptau | `3c7c43af23d73a2e…a975d10f` |
| pot10_beacon.ptau | `b328ec1bb976ab07…6a5729d2` |
| pot10_final.ptau | `a97ca7cc90004d7c…5082a6cb` |

### pot15

| maillon | sha256 |
|---|---|
| pot15_0000.ptau | `36de9f9ab2788b42…8bd19f5e` |
| pot15_party-a.ptau | `3b64e58ab1304253…916679da` |
| pot15_party-b.ptau | `8328e17b17de64ca…e46711d4` |
| pot15_party-c.ptau | `26de9c2a7d3d5afa…2edef8f5` |
| pot15_beacon.ptau | `daf8f70917c4ed4a…e92ad305` |
| pot15_final.ptau | `02298afbb991521e…d8fdd485` |

### pot16

| maillon | sha256 |
|---|---|
| pot16_0000.ptau | `528ee96e5cec968a…1419d550` |
| pot16_party-a.ptau | `f12314edceb22f19…afc2fe96` |
| pot16_party-b.ptau | `3889d576c2dc62b1…b839bc71` |
| pot16_party-c.ptau | `496ed2a4ac07e4d5…713e3fe3` |
| pot16_beacon.ptau | `987f07b199ee00e8…27b1e5d2` |
| pot16_final.ptau | `7e7521e425a20168…99059251` |

Chaque maillon « party » porte une attestation (`phase1/pot<taille>/`) liant le hash entrant publié au hash sortant produit ; l'entropie n'y figure que sous forme d'ENGAGEMENT (sha256 de `erebusid-ceremony-entropy:<entropie>` — irréversible).

## Phase 2 — par circuit (setup → A → B → C → beacon drand → zkey verify → preuve réelle)

### age_proof (pot10)

| maillon | sha256 |
|---|---|
| age_proof_0000.zkey | `ff8433a1800288ee…39978cf9` |
| age_proof_party-a.zkey | `6f26abecb948f382…60ed80c3` |
| age_proof_party-b.zkey | `c81a72b8a7cf0c3c…569881a0` |
| age_proof_party-c.zkey | `3692755515ff98ad…dd3df674` |
| **final zkey** (beacon drand) | `1f0115cf186c0484…c878e2d1` |
| vkey publiée | `f1c9ebe37b9e0e1c…30657830` |

### uniqueness (pot15)

| maillon | sha256 |
|---|---|
| uniqueness_0000.zkey | `3cd4404f32d4e310…082e8655` |
| uniqueness_party-a.zkey | `f3e703bada4dfabc…72413c38` |
| uniqueness_party-b.zkey | `31349a9da07b2012…8d1b64b3` |
| uniqueness_party-c.zkey | `d98d0097fe78c6bc…be394d89` |
| **final zkey** (beacon drand) | `35935c3fc6f22f97…1148ffbb` |
| vkey publiée | `f40965c9d67fb7a7…1c1860ae` |

### non_membership (pot15)

| maillon | sha256 |
|---|---|
| non_membership_0000.zkey | `993ad731e0bc57d3…dbe52e3e` |
| non_membership_party-a.zkey | `51497fb5934a3627…0aa03b4a` |
| non_membership_party-b.zkey | `65d383bcf2f75e81…5df8faa0` |
| non_membership_party-c.zkey | `681cfa6244fc9f43…5b1bc762` |
| **final zkey** (beacon drand) | `5a203668723a844a…7a7dc106` |
| vkey publiée | `00e3bc283045aa50…faf9ca10` |

### non_revocation (pot15)

| maillon | sha256 |
|---|---|
| non_revocation_0000.zkey | `7f7d1564b87ec5c7…194923b4` |
| non_revocation_party-a.zkey | `fbc182e9dd6689db…6d50e198` |
| non_revocation_party-b.zkey | `1984ba7d1e398624…a7445d9a` |
| non_revocation_party-c.zkey | `6845907eeb058e58…a57ad9eb` |
| **final zkey** (beacon drand) | `0710cf1f83eff7e7…b17302bc` |
| vkey publiée | `ed5cb097108f169d…59bbe46e` |

### composite_basic (pot16)

| maillon | sha256 |
|---|---|
| composite_basic_0000.zkey | `e831a12b6c7fe321…28dfbc7b` |
| composite_basic_party-a.zkey | `9dfb9cf56fb8dd65…147124b4` |
| composite_basic_party-b.zkey | `66aff6f4567f7067…3bf1bf20` |
| composite_basic_party-c.zkey | `389befadc8232338…6ffd0a03` |
| **final zkey** (beacon drand) | `4548068ad36b2281…d0728fd3` |
| vkey publiée | `1b5b5f099ba712b5…2e8050f8` |

### ghost_mode (pot16)

| maillon | sha256 |
|---|---|
| ghost_mode_0000.zkey | `d063b5d23d8803f9…9c48eebc` |
| ghost_mode_party-a.zkey | `d9bb532cde71919a…0bafd7bf` |
| ghost_mode_party-b.zkey | `7fe17a987713d6b4…1508d7aa` |
| ghost_mode_party-c.zkey | `09608af190cb015c…f78cbbe5` |
| **final zkey** (beacon drand) | `c7f46686f9a09c00…e3ec02cf` |
| vkey publiée | `cb98287ef4685760…67ba8664` |

Pour chaque circuit : `snarkjs zkey verify` (vérification cryptographique contre le r1cs reconstruit et le ptau de phase 1) PASS,
et une preuve RÉELLE (witness complet, `scripts/zk_demo_inputs.py`) vérifie sous la vkey de cérémonie — `phase2/<circuit>/proof.json` + `public.json` publiés ici.

## Incidents et réparations (journal complet : `logs/ceremony-log.txt`)

* **07:58 UTC — `coordinator-verify.sh` ÉCHOUE à la première exécution** : le champ `snarkjs` des 9 attestations de phase 1 contenait un retour à la ligne brut (le script du kit capturait `snarkjs --version`, qui sort avec le code 99, et le repli `|| echo unknown` s'insérait DANS la chaîne JSON). Les hash étaient corrects ; seul le champ de métadonnée était cassé. Réparation : `scripts/repair_attestations.py` a normalisé le champ (hash INTACTS, `coordinator_repair_note` ajoutée à chaque attestation) et `ceremony-kit/party-phase1.sh` a été corrigé (capture d'une seule ligne propre). Re-vérification : **117/0 VALID**.
* **08:33 UTC — régénération des preuves de démo** : le générateur indépendant `scripts/zk_demo_inputs.py` encodait `ctxField` aligné à gauche au lieu de la convention canonique `poseidon.rs::field_from_bytes` (octets en fin d'array BE). Les preuves restaient valides sous les clés de cérémonie mais n'étaient pas représentatives des preuves de production. Les SIX preuves ont été régénérées sous les MÊMES zkeys de cérémonie (clés/chaînes/beacon INTACTS), puis le manifeste reconstruit et coordinator-verify re-exécuté en entier. Les tests miroir EIP-0005 de `erebusid-net` (Rust) tombent alors au juste bit à bit.

## Vérification coordinateur (tout-ou-rien)

`coordinator-verify.sh --manifest ceremony-manifest.json` : **117 vérifications, 0 échec(s)** — **CEREMONY TRANSCRIPT VALID**.

Les binaires de paramètres (ptau/zkey/r1cs) ne sont PAS commis (politique d'artefacts) : ils sont liés par les hash ci-dessus et par `ceremony-manifest.json`. Les vkeys/proofs/publics, les attestations, le beacon et ce transcript sont publiés tels quels.

*Généré le 2026-12-30T09:19:38Z par `publish_run.py` — journal complet : `logs/ceremony-log.txt`.*
