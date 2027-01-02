#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ingest_vector.py — Extensible CLI Ingestion Helper for latam-gb-jm-jamaica-master-litigation.

Accepts a YAML or JSON file containing one vector object (or a list under `vectors:`),
auto-assigns the next GBJM-XXXX ID if omitted, validates the 10-point Vector/Node Doctrine,
appends to the active shard in .antigravity/knowledge/vector-index/, enforces bidirectional
links, and rebuilds the Timeline, Actor Matrix, Branches, 3D JSON, HTML Web & SHA-256 Manifest.

Usage:
    python .antigravity/tools/ingest_vector.py --input path/to/new_vectors.yaml
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_timeline_matrix_web as builder


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, help="Path to YAML or JSON file with vector(s) to ingest")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]), help="Repository root")
    ap.add_argument("--dry-run", action="store_true", help="Validate without modifying repository")
    args = ap.parse_args()

    repo = Path(args.repo)
    in_path = Path(args.input)
    raw = in_path.read_text(encoding="utf-8")
    data = json.loads(raw) if in_path.suffix.lower() == ".json" else yaml.safe_load(raw)
    incoming = data["vectors"] if isinstance(data, dict) and "vectors" in data else ([data] if isinstance(data, dict) else list(data))

    vecs, shard_docs = builder.load_all_shards(repo)
    existing_ids = {v["vector_id"] for v in vecs}
    max_num = max((int(v["vector_id"].split("-")[1]) for v in vecs if "-" in v["vector_id"] and v["vector_id"].split("-")[1].isdigit()), default=0)

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    target_sp, target_doc = shard_docs[-1]

    added = []
    for item in incoming:
        if not item.get("vector_id"):
            max_num += 1
            item["vector_id"] = f"GBJM-{max_num:04d}"
        if item["vector_id"] in existing_ids:
            print(f"ERROR: Duplicate vector_id {item['vector_id']} — completeness bias prohibits silent overwrite.")
            sys.exit(1)
        item.setdefault("hardened_date", today)
        item.setdefault("status", "PENDING_PRIMARY_SOURCE")
        item.setdefault("verification_agent", "ingest-vector-cli")
        item.setdefault("verification_authority", "PENDING_COUNSEL_AND_ARCHIVAL_CAPTURE")
        item.setdefault("cross_repo_links", [])
        item.setdefault("linked_vectors", [])
        missing = [f for f in builder.REQUIRED_VECTOR_FIELDS if item.get(f) in (None, "")]
        if missing:
            print(f"ERROR: {item['vector_id']} missing required 10-point doctrine fields: {missing}")
            sys.exit(1)
        existing_ids.add(item["vector_id"])
        added.append(item)

    if args.dry_run:
        print(f"DRY_RUN_OK: {len(added)} vector(s) validated: {[x['vector_id'] for x in added]}")
        return

    for v in target_doc["vector_index"]["vectors"]:
        v.pop("_shard", None)
    target_doc["vector_index"]["vectors"].extend(added)
    builder.write_lf(target_sp, yaml.safe_dump(target_doc, allow_unicode=True, sort_keys=False, width=1000))
    print(f"INGESTED {len(added)} vector(s) into {target_sp.name}: {[x['vector_id'] for x in added]}")

    builder.build_all(repo, verify_only=False)


if __name__ == "__main__":
    main()
