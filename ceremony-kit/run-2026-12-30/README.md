# run-2026-12-30 — exécution du protocole de production (répétition générale)

Exécution À L'ÉCHELLE COMPLÈTE de `ceremony-kit/PROTOCOL.md` le 2026-12-30 :
3 chaînes powers-of-tau (2^10/2^15/2^16), 6 circuits, beacon externe drand
(round fixé avant toute contribution), attestations par contribution,
vérification coordinateur tout-ou-rien.

**Honnêteté** : un seul acteur, une seule machine — PAS une cérémonie
distribuée. Checklist de production : `../CEREMONY-STATUS.md`.

| fichier | contenu |
|---|---|
| `ceremony-manifest.json` | le manifeste vérifié par `coordinator-verify.sh` (hash de tout) |
| `beacon/beacon.json` + `beacon-plan.txt` | l'enregistrement drand (deux sources, concordance) + le plan fixé avant contributions |
| `phase1/pot<taille>/` | les attestations de chaque partie |
| `phase2/<circuit>/` | attestations + vkey + preuve réelle + publics |
| `TRANSCRIPT.md` | le transcript lisible (hash, ordre temporel, vérifications) |
| `logs/ceremony-log.txt` | le journal complet de l'exécution (append-only, entropie rédigée) |

Les binaires (ptau/zkey) sont liés par hash dans le manifeste ; ils ne sont
pas commis (politique d'artefacts) et restent régénérables uniquement par une
nouvelle cérémonie — les entropies sont détruites, c'est le but.
