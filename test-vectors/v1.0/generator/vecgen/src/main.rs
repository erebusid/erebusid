//! Vector generator for the ErebusID repo docs and test-vectors.
//!
//! Calls the reference implementation (`erebusid-core`) directly and prints
//! hex outputs. Nothing here is invented: every printed value is computed by
//! the same functions the golden test suite re-asserts.
//!
//! Sections:
//!   1. nullifier vectors — context_key + nullifier for the published master
//!      key over the four canonical contexts (cross-checks nullifiers.json);
//!   2. rotation transcript (Appendix B.3) — pk_old/pk_new/sigma_old/
//!      sigma_new for ts = 1_800_000_000 (the exact computation of the
//!      `golden_rotation_transcript_b3` test), for transcripts.json.

use erebusid_core::keys::{context_key, MasterKey};
use erebusid_core::nullifier::nullifier;
use erebusid_core::rotation::sign_transcript;

fn hex32(b: &[u8]) -> String {
    hex::encode(b)
}

fn main() {
    // ---------------------------------------------------------------
    // 1. Nullifier vectors (Appendix B.1 / §3.3)
    // ---------------------------------------------------------------
    let sk_hex = "ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634";
    let mut sk = [0u8; 32];
    let sk_bytes = hex::decode(sk_hex).unwrap();
    sk.copy_from_slice(&sk_bytes);

    let contexts = [
        "erebus:voting:2027-fr",
        "erebus:social:general",
        "erebus:kyc-light:bank-eu",
        "erebus:audit:liveness-2026",
    ];

    println!("== nullifier vectors (sk_master = SHA3-256 of the v1.0 master-key label) ==");
    for ctx in contexts {
        let sk_ctx = context_key(&sk, ctx);
        let nul = nullifier(&sk, ctx);
        println!("ctx        = {ctx}");
        println!("  sk_ctx   = {}", hex32(&sk_ctx));
        println!("  nullifier= {}", hex32(&nul));
    }

    // Unlinkability demonstration (§3.3 property 2) — same sk, two contexts.
    println!("\n== unlinkability (§3.3.2): nullifier(sk, ctx1) vs nullifier(sk, ctx2) ==");
    println!("  a = {}", hex32(&nullifier(&sk, "erebus:voting:2027-fr")));
    println!("  b = {}", hex32(&nullifier(&sk, "erebus:social:general")));

    // ---------------------------------------------------------------
    // 2. Rotation transcript (Appendix B.3) — same computation as
    //    golden_vectors.rs::golden_rotation_transcript_b3
    // ---------------------------------------------------------------
    let registry_sk_hex = {
        // registry identity_1 of nullifiers.json: sk_1 = SHA3-256 of the label
        use sha3::{Digest, Sha3_256};
        let digest: [u8; 32] =
            Sha3_256::digest(b"erebusid:test-vector:v1.0:identity-1").into();
        digest
    };

    let sk_old = MasterKey::from_seed(&sk);
    let sk_new = MasterKey::from_seed(&registry_sk_hex);
    let ts: u64 = 1_800_000_000;
    let rot = sign_transcript(&sk_old, &sk_new, ts);

    println!("\n== rotation transcript (Appendix B.3, ts = {ts}) ==");
    println!("pk_old    = {}", hex32(&rot.pk_old));
    println!("pk_new    = {}", hex32(&rot.pk_new));
    println!("sigma_old = {}", hex::encode(rot.sigma_old));
    println!("sigma_new = {}", hex::encode(rot.sigma_new));
    println!("ts        = {ts}");
    println!("pk_old == pk(sk_master): {}", rot.pk_old == sk_old.pk());
    println!("pk_new == pk(identity-1): {}", rot.pk_new == sk_new.pk());
}
