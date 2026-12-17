"""Command-line interface for the OpenLine Independent Frontier Stack (`openline-ifs`)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .demo import run_demo
from .mesh import SovereignResearchNode, VALID_ARTIFACT_KINDS


def _load_json_arg(raw_json: str | None, file_path: str | None, default: dict[str, Any] | None = None) -> dict[str, Any]:
    if file_path:
        data = json.loads(Path(file_path).read_text(encoding="utf-8"))
    elif raw_json:
        data = json.loads(raw_json)
    elif default is not None:
        data = dict(default)
    else:
        raise ValueError("Must supply JSON via inline flag or file path")
    if not isinstance(data, dict):
        raise ValueError("JSON input must be an object")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="openline-ifs",
        description="OpenLine Independent Frontier Stack — Change the AI. Keep the work.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Initialize a local sovereign researcher node")
    p_init.add_argument("--state-dir", default=".openline_ifs", help="Local state directory")
    p_init.add_argument("--node-id", default=None, help="Human-readable node identifier")
    p_init.add_argument("--hardware", default="consumer-cpu", help="Hardware profile label")

    p_status = sub.add_parser("status", help="Show sovereign node identity, authority, budget, and local artifacts")
    p_status.add_argument("--state-dir", default=".openline_ifs")

    p_spec = sub.add_parser("register-spec", help="Register a receiver-approved verification spec for an objective")
    p_spec.add_argument("--state-dir", default=".openline_ifs")
    p_spec.add_argument("--objective-id", required=True, help="Objective identifier")
    p_spec.add_argument("--verifier", required=True, help="Deterministic verifier name (equation, ols, interval, composition)")
    p_spec.add_argument("--spec-json", default=None, help="JSON object describing the receiver-approved spec")
    p_spec.add_argument("--spec-file", default=None, help="Path to JSON file describing the receiver-approved spec")

    p_submit = sub.add_parser("submit", help="Sign and publish a research artifact to this local node")
    p_submit.add_argument("--state-dir", default=".openline_ifs")
    p_submit.add_argument("--objective-id", required=True)
    p_submit.add_argument("--kind", default="CLAIM", choices=list(VALID_ARTIFACT_KINDS))
    p_submit.add_argument("--title", required=True)
    p_submit.add_argument("--artifact-id", default=None)
    p_submit.add_argument("--content-json", default=None, help="Artifact content as a JSON object")
    p_submit.add_argument("--content-file", default=None, help="Path to artifact content JSON file")
    p_submit.add_argument("--verifier", default=None, help="Optional verifier name")
    p_submit.add_argument("--parent-ids", default="", help="Comma-separated parent artifact IDs")
    p_submit.add_argument("--target-id", default=None, help="Target artifact ID (for CORRECTION/CHALLENGE/REPRODUCTION)")
    p_submit.add_argument("--model-used", default="local-deterministic")

    p_chal = sub.add_parser("challenge", help="Sign and record a permissionless challenge against an artifact")
    p_chal.add_argument("--state-dir", default=".openline_ifs")
    p_chal.add_argument("--objective-id", required=True)
    p_chal.add_argument("--target-id", required=True)
    p_chal.add_argument("--reason", required=True)
    p_chal.add_argument("--counter-json", default="{}", help="Counter-evidence JSON object")
    p_chal.add_argument("--artifact-id", default=None)

    p_repro = sub.add_parser("reproduce", help="Sign and record a peer reproduction assertion")
    p_repro.add_argument("--state-dir", default=".openline_ifs")
    p_repro.add_argument("--objective-id", required=True)
    p_repro.add_argument("--target-id", required=True)
    p_repro.add_argument("--not-reproduced", action="store_true", help="Record a negative reproduction assertion")
    p_repro.add_argument("--report-json", default="{}", help="Verification report JSON object")
    p_repro.add_argument("--artifact-id", default=None)

    p_withdraw = sub.add_parser("withdraw", help="Withdraw an artifact locally and propagate dependency invalidation")
    p_withdraw.add_argument("--state-dir", default=".openline_ifs")
    p_withdraw.add_argument("--artifact-id", required=True)
    p_withdraw.add_argument("--reason", default="withdrawn_by_operator")

    p_list = sub.add_parser("list", help="List locally held mesh artifacts and their computed standing")
    p_list.add_argument("--state-dir", default=".openline_ifs")
    p_list.add_argument("--objective-id", default=None)

    p_stop = sub.add_parser("stop", help="Trigger durable fail-closed STOP on this sovereign node")
    p_stop.add_argument("--state-dir", default=".openline_ifs")
    p_stop.add_argument("--reason", default="operator_stop")

    p_demo = sub.add_parser("demo", help="Run the complete 9-stage zero-spend local demonstration")
    p_demo.add_argument("--work-dir", default=None, help="Optional persistent directory for demo outputs")
    p_demo.add_argument("--json", action="store_true", help="Print JSON summary at the end")

    p_export = sub.add_parser("export-mesh", help="Export signed mesh artifacts to a portable JSON bundle")
    p_export.add_argument("--state-dir", default=".openline_ifs")
    p_export.add_argument("--out", required=True, help="Output bundle JSON path")

    p_sync = sub.add_parser("sync-mesh", help="Ingest and independently verify a peer mesh bundle")
    p_sync.add_argument("--state-dir", default=".openline_ifs")
    p_sync.add_argument("--bundle", required=True, help="Input peer mesh bundle JSON path")

    args = parser.parse_args(argv)

    if args.cmd == "init":
        node = SovereignResearchNode(args.state_dir, node_id=args.node_id, hardware_profile=args.hardware)
        print(json.dumps({
            "status": "INITIALIZED",
            "node_id": node.node_id,
            "public_key": node.public_key,
            "state_dir": str(Path(args.state_dir).resolve()),
            "budget": node.budget.summary(),
        }, indent=2))
        return 0

    if args.cmd == "status":
        node = SovereignResearchNode(args.state_dir)
        print(json.dumps({
            "node_id": node.node_id,
            "public_key": node.public_key,
            "active_epoch": node.authority.active_epoch_id,
            "stopped": node.authority.stopped,
            "stop_seq": node.authority.stop_seq,
            "budget": node.budget.summary(),
            "approved_objectives": sorted(node.objective_specs.keys()),
            "artifacts_count": len(node.artifacts),
            "quarantined_count": len(node.quarantined_ids),
        }, indent=2))
        return 0

    if args.cmd == "register-spec":
        node = SovereignResearchNode(args.state_dir)
        spec = _load_json_arg(args.spec_json, args.spec_file)
        rec = node.register_objective_spec(args.objective_id, verifier_name=args.verifier, spec=spec)
        print(json.dumps({"status": "REGISTERED", **rec}, indent=2))
        return 0

    if args.cmd == "submit":
        node = SovereignResearchNode(args.state_dir)
        content = _load_json_arg(args.content_json, args.content_file)
        parents = [p.strip() for p in args.parent_ids.split(",") if p.strip()]
        env = node.publish_artifact(
            kind=args.kind,
            objective_id=args.objective_id,
            title=args.title,
            content=content,
            verifier_name=args.verifier,
            parent_artifact_ids=parents,
            target_artifact_id=args.target_id,
            artifact_id=args.artifact_id,
            model_used=args.model_used,
        )
        aid = env["payload"]["artifact_id"]
        print(json.dumps({
            "artifact_id": aid,
            "payload_sha256": env["payload_sha256"],
            "standing": node.local_standing[aid],
        }, indent=2))
        return 0

    if args.cmd == "challenge":
        node = SovereignResearchNode(args.state_dir)
        counter = _load_json_arg(args.counter_json, None, default={})
        env = node.publish_challenge(
            target_artifact_id=args.target_id,
            objective_id=args.objective_id,
            reason=args.reason,
            counter_evidence=counter,
            artifact_id=args.artifact_id,
        )
        aid = env["payload"]["artifact_id"]
        print(json.dumps({
            "challenge_id": aid,
            "target_artifact_id": args.target_id,
            "target_standing": node.local_standing.get(args.target_id),
        }, indent=2))
        return 0

    if args.cmd == "reproduce":
        node = SovereignResearchNode(args.state_dir)
        report = _load_json_arg(args.report_json, None, default={})
        env = node.publish_reproduction(
            target_artifact_id=args.target_id,
            objective_id=args.objective_id,
            reproduced=not args.not_reproduced,
            verification_report=report,
            artifact_id=args.artifact_id,
        )
        aid = env["payload"]["artifact_id"]
        print(json.dumps({
            "reproduction_id": aid,
            "target_artifact_id": args.target_id,
            "target_standing": node.local_standing.get(args.target_id),
        }, indent=2))
        return 0

    if args.cmd == "withdraw":
        node = SovereignResearchNode(args.state_dir)
        st = node.withdraw_artifact(args.artifact_id, reason=args.reason)
        print(json.dumps({"status": "WITHDRAWN", "standing": st}, indent=2))
        return 0

    if args.cmd == "list":
        node = SovereignResearchNode(args.state_dir)
        items = []
        for aid, st in node.local_standing.items():
            if args.objective_id and st.get("objective_id") != args.objective_id:
                continue
            env = node.artifacts[aid]
            items.append({
                "artifact_id": aid,
                "kind": st.get("kind"),
                "objective_id": st.get("objective_id"),
                "title": env["payload"].get("title"),
                "author_node_id": st.get("author_node_id"),
                "receipt_status": st.get("receipt_status"),
                "validity_status": st.get("validity_status"),
                "reason": st.get("reason"),
            })
        print(json.dumps(items, indent=2))
        return 0

    if args.cmd == "stop":
        node = SovereignResearchNode(args.state_dir)
        rcpt = node.authority.stop(reason=args.reason)
        print(json.dumps({
            "status": "STOPPED",
            "stopped": node.authority.stopped,
            "stop_seq": node.authority.stop_seq,
            "active_epoch": node.authority.active_epoch_id,
            "receipt_id": rcpt["payload"]["receipt_id"],
        }, indent=2))
        return 0

    if args.cmd == "demo":
        summary = run_demo(work_dir=args.work_dir, verbose=not args.json)
        if args.json:
            print(json.dumps(summary, indent=2))
        return 0 if summary.get("status") == "PASS" else 1

    if args.cmd == "export-mesh":
        node = SovereignResearchNode(args.state_dir)
        bundle = node.export_mesh_bundle(args.out)
        print(json.dumps({"exported_artifacts": len(bundle["artifacts"]), "out": args.out}, indent=2))
        return 0

    if args.cmd == "sync-mesh":
        node = SovereignResearchNode(args.state_dir)
        bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        results = node.sync_from_bundle(bundle)
        print(json.dumps([
            {
                "artifact_id": r.artifact_id,
                "accepted": r.accepted_into_mesh,
                "receipt_status": r.receipt_status,
                "validity_status": r.validity_status,
                "reason": r.reason,
            }
            for r in results
        ], indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
