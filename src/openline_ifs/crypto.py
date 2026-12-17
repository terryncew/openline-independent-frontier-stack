"""Cryptographic primitives and OpenLine receipt envelopes (`openline.guard.receipt.v1`).

Provides deterministic canonical JSON serialization, SHA-256 content addressing,
Ed25519 sovereign node identities, and hash-chained OpenLine receipt envelopes
compatible with standalone zero-engine-import verification.

Important epistemic boundary:
    A valid Ed25519 receipt proves *provenance, authorship, and tamper-evident
    integrity*. It NEVER establishes mathematical or empirical truth. Truth
    requires independent verification (see `verifiers.py` and `mesh.py`).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

RECEIPT_SCHEMA = "openline.guard.receipt.v1"
ARTIFACT_SCHEMA = "openline.ifs.artifact.v1"


class ReceiptVerificationError(Exception):
    """Raised when a receipt or artifact fails cryptographic verification."""


def canonical_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON bytes with sorted keys and no NaN/Infinity."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes | str | dict | list) -> str:
    """Return lowercase 64-char hex SHA-256 digest of bytes, text, or JSON object."""
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = canonical_bytes(data)
    return hashlib.sha256(raw).hexdigest()


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * ((-len(text)) % 4))


def decode_key_or_sig(val: str) -> bytes:
    val = val.strip()
    if len(val) in (64, 128) and all(c in "0123456789abcdefABCDEF" for c in val):
        return bytes.fromhex(val)
    return b64d(val)


@dataclass
class SovereignIdentity:
    """Ed25519 identity owned by a local researcher node or receiver."""

    node_id: str
    _private_key: Ed25519PrivateKey

    @classmethod
    def generate(cls, node_id: str | None = None, seed: bytes | None = None) -> SovereignIdentity:
        if seed is not None:
            if len(seed) != 32:
                raise ValueError("Ed25519 seed must be exactly 32 bytes")
            priv = Ed25519PrivateKey.from_private_bytes(seed)
        else:
            priv = Ed25519PrivateKey.from_private_bytes(os.urandom(32))
        pub_hex = priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
        resolved_id = node_id or f"node-{pub_hex[:12]}"
        return cls(node_id=resolved_id, _private_key=priv)

    @property
    def public_hex(self) -> str:
        return self._private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    @property
    def seed_bytes(self) -> bytes:
        return self._private_key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "node_id": self.node_id,
            "public_hex": self.public_hex,
            "seed_hex": self.seed_bytes.hex(),
        }
        p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return p

    @classmethod
    def load(cls, path: str | Path) -> SovereignIdentity:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        seed = bytes.fromhex(data["seed_hex"])
        ident = cls.generate(node_id=data["node_id"], seed=seed)
        if ident.public_hex != data.get("public_hex"):
            raise ReceiptVerificationError("saved_identity_public_key_mismatch")
        return ident

    def sign_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Wrap payload in a canonical Ed25519-signed OpenLine receipt envelope."""
        raw = canonical_bytes(payload)
        digest = hashlib.sha256(raw).hexdigest()
        sig = self._private_key.sign(raw)
        return {
            "payload": payload,
            "payload_sha256": digest,
            "signer_node_id": self.node_id,
            "signer_pub": self.public_hex,
            "signature": b64e(sig),
        }


def build_receipt(
    identity: SovereignIdentity,
    *,
    operation: str,
    status: str,
    subject_id: str,
    content_sha256: str,
    epoch_id: str,
    prev_receipt_sha256: str = "GENESIS",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a signed OpenLine receipt envelope."""
    payload = {
        "schema": RECEIPT_SCHEMA,
        "receipt_id": f"rcpt-{uuid.uuid4().hex[:16]}",
        "operation": operation,
        "status": status,
        "subject_id": subject_id,
        "content_sha256": content_sha256,
        "epoch_id": epoch_id,
        "prev_receipt_sha256": prev_receipt_sha256,
        "issued_at": int(time.time()),
        "issuer_node_id": identity.node_id,
        "metadata": metadata or {},
    }
    return identity.sign_payload(payload)


def verify_envelope(
    envelope: dict[str, Any],
    *,
    expected_pub: str | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Verify an Ed25519-signed envelope fail-closed."""
    if not isinstance(envelope, dict):
        return False, "envelope_not_dict", {}

    env = envelope
    while "receipt" in env and isinstance(env["receipt"], dict) and "payload" in env["receipt"]:
        env = env["receipt"]

    if "payload" not in env or "payload_sha256" not in env:
        return False, "missing_payload_or_digest", {}

    payload = env["payload"]
    if not isinstance(payload, dict):
        return False, "payload_not_dict", {}

    try:
        raw = canonical_bytes(payload)
    except (TypeError, ValueError) as exc:
        return False, f"canonical_serialization_failed:{type(exc).__name__}", {}

    computed = hashlib.sha256(raw).hexdigest()
    if computed != env["payload_sha256"]:
        return False, "payload_sha256_mismatch", {}

    sig_str = env.get("signature")
    pub_str = env.get("signer_pub") or expected_pub
    if not sig_str or not pub_str:
        return False, "missing_signature_or_signer_pub", {}

    if expected_pub is not None and pub_str != expected_pub:
        return False, "signer_pub_mismatch", {}

    try:
        pub_bytes = decode_key_or_sig(pub_str)
        sig_bytes = decode_key_or_sig(sig_str)
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, raw)
    except Exception as exc:
        return False, f"ed25519_signature_invalid:{type(exc).__name__}", {}

    return True, "VERIFIED_ED25519_RECEIPT", {
        "receipt_id": payload.get("receipt_id") or payload.get("artifact_id") or computed[:16],
        "schema": payload.get("schema", "unknown"),
        "operation": payload.get("operation") or payload.get("kind") or "unknown",
        "status": payload.get("status", "signed"),
        "payload_sha256": computed,
        "signer_pub": pub_str,
    }
