#!/usr/bin/env python3
"""OpenLine Independent Frontier Stack — Standalone Zero-Engine-Import Verifier.

Imports ONLY Python standard library + `cryptography.hazmat.primitives.asymmetric.ed25519`.
Never imports `openline_ifs`. Independently verifies:
  1. Single Ed25519 receipt or mesh artifact envelopes (`--envelope`).
  2. Exported portable Living Project bundles (`--portable-bundle`).
  3. Exported Research Mesh bundles (`--mesh-bundle`).
  4. Read-only SQLite node state directories (`--state-dir`, opened with `?mode=ro`),
     verifying every receipt in `receipt_chain` (digest, Ed25519 signature, unbroken
     `prev_receipt_sha256` chain), every project state digest, and every persisted
     mesh artifact envelope in `mesh_state.sqlite` when present.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * ((-len(text)) % 4))


def decode_key_or_sig(val: str) -> bytes:
    val = val.strip()
    if len(val) in (64, 128) and all(c in "0123456789abcdefABCDEF" for c in val):
        return bytes.fromhex(val)
    return b64d(val)


def verify_envelope(env: dict[str, Any], expected_pub: str | None = None) -> tuple[bool, str]:
    if not isinstance(env, dict) or "payload" not in env or "payload_sha256" not in env:
        return False, "missing_payload_or_digest"
    raw = canonical_bytes(env["payload"])
    computed = hashlib.sha256(raw).hexdigest()
    if computed != env["payload_sha256"]:
        return False, "payload_sha256_mismatch"
    pub = env.get("signer_pub") or expected_pub
    sig = env.get("signature")
    if not pub or not sig:
        return False, "missing_signature_or_pub"
    if expected_pub and pub != expected_pub:
        return False, "signer_pub_mismatch"
    try:
        Ed25519PublicKey.from_public_bytes(decode_key_or_sig(pub)).verify(decode_key_or_sig(sig), raw)
    except Exception as exc:
        return False, f"ed25519_invalid:{type(exc).__name__}"
    return True, "VERIFIED"


def verify_state_dir(state_dir: Path) -> dict[str, Any]:
    db_path = state_dir / "research_state.sqlite"
    ident_path = state_dir / "node_identity.json"
    if not db_path.exists():
        return {"ok": False, "error": f"missing_db:{db_path}"}

    expected_pub = None
    if ident_path.exists():
        expected_pub = json.loads(ident_path.read_text(encoding="utf-8")).get("public_hex")

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT seq, receipt_id, payload_sha256, prev_receipt_sha256, receipt_json FROM receipt_chain ORDER BY seq ASC"
        ).fetchall()
        prev_expected = "GENESIS"
        checked = 0
        for seq, rid, psha, prev_sha, rjson in rows:
            if prev_sha != prev_expected:
                return {"ok": False, "error": f"broken_chain_at_seq:{seq}"}
            env = json.loads(rjson)
            ok, reason = verify_envelope(env, expected_pub=expected_pub)
            if not ok:
                return {"ok": False, "error": f"invalid_receipt:{rid}:{reason}"}
            if env["payload_sha256"] != psha:
                return {"ok": False, "error": f"db_digest_mismatch:{rid}"}
            prev_expected = psha
            checked += 1

        projs = conn.execute("SELECT project_id, state_json, state_sha256 FROM projects").fetchall()
        for pid, sjson, ssha in projs:
            if hashlib.sha256(sjson.encode("utf-8")).hexdigest() != ssha:
                return {"ok": False, "error": f"project_state_digest_mismatch:{pid}"}
    finally:
        conn.close()

    mesh_checked = 0
    mesh_db = state_dir / "mesh_state.sqlite"
    if mesh_db.exists():
        mconn = sqlite3.connect(f"file:{mesh_db}?mode=ro", uri=True)
        try:
            mrows = mconn.execute(
                "SELECT artifact_id, payload_sha256, content_sha256, envelope_json FROM mesh_artifacts ORDER BY seq ASC"
            ).fetchall()
            for aid, psha, csha, ejson in mrows:
                env = json.loads(ejson)
                ok, reason = verify_envelope(env)
                if not ok:
                    return {"ok": False, "error": f"invalid_mesh_artifact:{aid}:{reason}"}
                if env["payload_sha256"] != psha:
                    return {"ok": False, "error": f"mesh_payload_sha_mismatch:{aid}"}
                payload = env["payload"]
                if payload.get("author_pub") != env.get("signer_pub"):
                    return {"ok": False, "error": f"mesh_author_pub_mismatch:{aid}"}
                if hashlib.sha256(canonical_bytes(payload["content"])).hexdigest() != csha:
                    return {"ok": False, "error": f"mesh_content_sha_mismatch:{aid}"}
                mesh_checked += 1
        finally:
            mconn.close()

    return {
        "ok": True,
        "receipts_verified": checked,
        "projects_verified": len(projs),
        "mesh_artifacts_verified": mesh_checked,
        "node_public_key": expected_pub,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Standalone zero-engine-import OpenLine IFS receipt verifier")
    ap.add_argument("--envelope", help="Path to a signed receipt or mesh artifact JSON file")
    ap.add_argument("--portable-bundle", help="Path to an exported portable project bundle JSON")
    ap.add_argument("--mesh-bundle", help="Path to an exported mesh bundle JSON")
    ap.add_argument("--state-dir", help="Path to a sovereign node state directory (read-only SQLite check)")
    args = ap.parse_args(argv)

    if args.state_dir:
        res = verify_state_dir(Path(args.state_dir))
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.envelope:
        env = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
        ok, reason = verify_envelope(env)
        print(json.dumps({"ok": ok, "reason": reason}, indent=2))
        return 0 if ok else 1

    if args.portable_bundle:
        env = json.loads(Path(args.portable_bundle).read_text(encoding="utf-8"))
        ok, reason = verify_envelope(env)
        if ok:
            proj = env["payload"]["project"]
            state_sha = hashlib.sha256(canonical_bytes(proj["state"])).hexdigest()
            ok = state_sha == proj["state_sha256"]
            reason = "VERIFIED_PORTABLE_BUNDLE" if ok else "state_sha256_mismatch"
        print(json.dumps({"ok": ok, "reason": reason}, indent=2))
        return 0 if ok else 1

    if args.mesh_bundle:
        bundle = json.loads(Path(args.mesh_bundle).read_text(encoding="utf-8"))
        arts = bundle.get("artifacts", [])
        failed = []
        for a in arts:
            ok, reason = verify_envelope(a)
            if not ok:
                failed.append({"artifact_id": a.get("payload", {}).get("artifact_id"), "reason": reason})
        res = {"ok": len(failed) == 0, "total_artifacts": len(arts), "failed": failed}
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1

    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
