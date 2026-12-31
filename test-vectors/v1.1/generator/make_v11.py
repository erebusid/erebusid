#!/usr/bin/env python3
"""make_v11.py — regenerates test-vectors/v1.1/ from a ceremony run directory.

Every number in the published vectors comes from a file produced by the
ceremony (no invented value): the vkeys/proofs/publics are copied verbatim
from phase2/<circuit>/, the beacon from the drand record, the chain hashes
from ceremony-manifest.json (itself re-verified by coordinator-verify.sh).

Usage:
  python3 test-vectors/v1.1/generator/make_v11.py [--run <run-dir>]
"""

import argparse
import hashlib
import json
import shutil
from pathlib import Path

CIRCUITS = ["age_proof", "uniqueness", "non_membership", "non_revocation",
            "composite_basic", "ghost_mode"]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="/home/z/my-project/ceremony-run-20261230",
                    help="ceremony run dir (ceremony_full.sh output)")
    args = ap.parse_args()
    run = Path(args.run)
    repo = Path(__file__).resolve().parents[3]
    man = json.loads((run / "ceremony-manifest.json").read_text())
    beacon = json.loads((run / "beacon" / "beacon.json").read_text())

    out = repo / "test-vectors" / "v1.1"
    out.mkdir(parents=True, exist_ok=True)

    for c in CIRCUITS:
        d = run / "phase2" / c
        for src, dst in ((f"{c}_vkey.json", f"{c}_vkey.json"),
                         ("proof.json", f"{c}_proof.json"),
                         ("public.json", f"{c}_public.json")):
            shutil.copy(d / src, out / dst)
        print(f"[OK] {c}: vkey + proof + public (copiés tels quels de la cérémonie)")

    chains = {}
    for c in CIRCUITS:
        ch = man["phase2"][c]
        steps = []
        for st in ch["steps"]:
            att = st.get("attestation_file")
            steps.append({
                "file": Path(st["file"]).name,
                "sha256": st["sha256"],
                "party": Path(att).name if att else None,
            })
        chains[c] = {
            "r1cs_sha256": ch["r1cs_sha256"],
            "ptau_sha256": ch["ptau_sha256"],
            "final_zkey_sha256": ch["final_zkey_sha256"],
            "final_vkey_sha256": ch["final_vkey_sha256"],
            "steps": steps,
        }

    transcript = {
        "version": "1.1",
        "ceremony": man["ceremony"],
        "protocol": man["protocol"],
        "date": man["date"],
        "honesty_note": man["honesty_note"],
        "beacon": {
            "authority": beacon["authority"],
            "round": beacon["round"],
            "signature": beacon["signature"],
            "sha256_signature_hex": beacon["sha256_signature_hex"],
            "chain_hash": beacon["chain_hash"],
            "record_file": "ceremony-kit/run-2026-12-30/beacon/beacon.json",
            "note": ("the signature field is the EXACT snarkjs beacon input used "
                     "for every phase-1 AND phase-2 beacon of the run; the "
                     "cryptographic BLS check against the drand group key is "
                     "each party's step (PROTOCOL.md §4, drand client)"),
        },
        "chains": chains,
        "witness_provenance": man["witness_provenance"],
        "run_manifest_sha256": sha256_file(run / "ceremony-manifest.json"),
        "generated_by": "test-vectors/v1.1/generator/make_v11.py",
    }
    (out / "ceremony_transcript.json").write_text(
        json.dumps(transcript, indent=2) + "\n")
    print("[OK] ceremony_transcript.json")

    files = {}
    for p in sorted(out.iterdir()):
        if p.is_file() and p.name != "manifest.json":
            files[p.name] = sha256_file(p)
    manifest = {
        "version": "1.1",
        "generator": "test-vectors/v1.1/generator/make_v11.py",
        "files": files,
        "note": ("every file of this directory is hash-listed here; "
                 "ceremony_transcript.json binds the vkeys to the "
                 "drand-beaconed ceremony chains"),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"[OK] manifest.json ({len(files)} fichiers hash-listés)")


if __name__ == "__main__":
    main()
