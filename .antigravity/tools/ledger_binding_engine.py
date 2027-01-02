#!/usr/bin/env python3
"""
Reusable Ledger Scanner, Declarative Artifact Binder & Marker-Safe Worklist Updater (v2.0).

Universal, schema-adaptive module (stdlib only; optional PyYAML for YAML bindings):
  - Normalizes legacy (`source_id`/`artifact_id`/`verification_status`) AND modern
    (`key`/`status`/`cas_sha256`) Immutable_Ledger/*.meta.json sidecar schemas.
  - Verifies on-disk SHA-256 checksums (streaming, bounded RAM) and %PDF- magic headers.
  - Supports CAS pointer sidecars (`cas_sha256` referencing _INFRASTRUCTURE/CAS_Vault/objects/ab/cd/...).
  - Applies declarative primary/supporting artifact bindings without hardcoding IDs.
  - Updates ONLY the <!-- AUTO-LEDGER-STATS:START/END --> block in
    00_Master_Knowledge_Base/Honest_Gaps_and_Archival_Worklist.md,
    preserving 100% of curated prose outside the markers.
  - Enforces status discipline (never promotes records to VERIFIED without human/counsel sign-off).
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
from pathlib import Path

AUTO_STATS_START = "<!-- AUTO-LEDGER-STATS:START -->"
AUTO_STATS_END = "<!-- AUTO-LEDGER-STATS:END -->"
DEFAULT_LEDGER_REL = Path("03_Evidentiary_Exhibits") / "Immutable_Ledger"
DEFAULT_BINDINGS_REL = Path(".antigravity") / "datasets" / "vector_artifact_bindings.yaml"
DEFAULT_WORKLIST_REL = Path("00_Master_Knowledge_Base") / "Honest_Gaps_and_Archival_Worklist.md"


def normalize_id(raw_id: str) -> str:
    return raw_id.strip().replace("_", "-")


def sha256_stream(fpath: Path) -> tuple[str, int, bytes]:
    h = hashlib.sha256()
    size = 0
    head = b""
    with fpath.open("rb") as f:
        while True:
            chunk = f.read(1048576)
            if not chunk:
                break
            if not head:
                head = chunk[:8]
            size += len(chunk)
            h.update(chunk)
    return h.hexdigest(), size, head


def scan_ledger_summary(ledger_dir: Path, cas_root: Path | None = None) -> dict:
    """Scan Immutable_Ledger/*.meta.json and verify actual bytes + SHA-256 + PDF magic."""
    summary: dict = {
        "captured": {},
        "total_clean_artifacts": 0,
        "total_bytes": 0,
        "total_mb": 0.0,
        "sidecar_count": 0,
        "failed_receipts": 0,
        "missing_files": [],
        "hash_mismatches": [],
        "bad_pdfs": [],
        "verified_count": 0,
        "unauthenticated_count": 0,
        "other_status_count": 0,
        "cas_pointer_count": 0,
        "by_prefix": collections.Counter(),
    }
    if not ledger_dir.is_dir():
        return summary

    for mp in sorted(ledger_dir.glob("*.meta.json")):
        summary["sidecar_count"] += 1
        if mp.name.endswith("_FAILED.meta.json"):
            summary["failed_receipts"] += 1
            continue
        try:
            meta = json.loads(mp.read_text(encoding="utf-8"))
        except Exception:
            summary["missing_files"].append(mp.name)
            continue

        # Universal multi-schema field extraction (legacy + CC39 vault + CAS pointer)
        sid = str(meta.get("source_id") or meta.get("artifact_id") or meta.get("key") or "").strip()
        fname = str(meta.get("artifact_filename") or meta.get("artifact_file") or meta.get("filename") or "").strip()
        status = str(meta.get("verification_status") or meta.get("evidentiary_status") or meta.get("status") or "").strip()
        expected_sha = str(meta.get("sha256") or meta.get("cas_sha256") or "").strip().lower()

        if status.upper() == "CAPTURE_FAILED":
            summary["failed_receipts"] += 1
            continue

        fpath: Path | None = (ledger_dir / fname) if fname else None
        is_cas_ptr = False
        if (fpath is None or not fpath.is_file()) and cas_root and expected_sha and len(expected_sha) == 64:
            ext = Path(fname).suffix.lower() if fname else str(meta.get("ext") or ".bin").lower()
            cand = cas_root / "objects" / expected_sha[:2] / expected_sha[2:4] / f"{expected_sha}{ext}"
            if cand.is_file():
                fpath = cand
                is_cas_ptr = True

        if fpath is None or not fpath.is_file():
            summary["missing_files"].append(fname or mp.name)
            continue

        actual_sha, fsize, head = sha256_stream(fpath)
        if not expected_sha or actual_sha != expected_sha:
            summary["hash_mismatches"].append(fname or mp.name)
            continue
        if fpath.suffix.lower() == ".pdf" and not head.startswith(b"%PDF-"):
            summary["bad_pdfs"].append(fname or mp.name)

        summary["total_clean_artifacts"] += 1
        summary["total_bytes"] += fsize
        if is_cas_ptr:
            summary["cas_pointer_count"] += 1
        if status == "VERIFIED":
            summary["verified_count"] += 1
        elif status == "PUBLIC_CAPTURE_UNAUTHENTICATED":
            summary["unauthenticated_count"] += 1
        else:
            summary["other_status_count"] += 1

        norm_id = normalize_id(sid)
        parts = norm_id.split("-")
        if len(parts) >= 2 and parts[0].upper() in ("BRIEF", "BILL", "CC39", "ROYAL", "TREATY", "DEED"):
            prefix = parts[0].upper()
        elif len(parts) >= 2:
            prefix = "-".join(parts[:2])
        else:
            prefix = norm_id or "UNKNOWN"
        summary["by_prefix"][prefix] += 1

        if norm_id and status in ("PUBLIC_CAPTURE_UNAUTHENTICATED", "VERIFIED"):
            summary["captured"][norm_id] = {
                "source_id": norm_id,
                "raw_key": sid,
                "artifact_filename": fname or fpath.name,
                "sha256": actual_sha,
                "bytes": fsize,
                "verification_status": status,
                "cas_pointer": is_cas_ptr,
            }

    summary["total_mb"] = round(summary["total_bytes"] / (1024 * 1024), 2)
    return summary


def load_artifact_bindings(bindings_file: Path) -> dict[str, dict]:
    if not bindings_file.is_file():
        return {}
    text = bindings_file.read_text(encoding="utf-8")
    if bindings_file.suffix.lower() == ".json":
        raw = json.loads(text) or {}
    else:
        import yaml
        raw = yaml.safe_load(text) or {}
    return dict(raw.get("bindings") or {})


def apply_artifact_bindings(vector: dict, binding: dict, captured: dict[str, dict]) -> tuple[dict, set[str]]:
    bound: set[str] = set()
    vid = vector.get("vector_id", "<unknown>")
    override_primary = binding.get("primary_artifact_id")
    if override_primary:
        norm_override = normalize_id(override_primary)
        if norm_override not in captured:
            raise ValueError(f"primary_artifact_id {norm_override} for {vid} not found in ledger")
        vector["source_artifact_id"] = norm_override

    raw_primary = vector.get("source_artifact_id") or ""
    art_id = normalize_id(raw_primary) if raw_primary else None
    vector["source_artifact_id"] = art_id
    if art_id and art_id in captured:
        vector["source_artifact_hash"] = captured[art_id]["sha256"]
        vector["source_artifact_file"] = captured[art_id]["artifact_filename"]
        vector["status"] = "PUBLIC_CAPTURE_UNAUTHENTICATED"
        bound.add(art_id)
    else:
        vector["source_artifact_hash"] = None
        vector["source_artifact_file"] = None
        vector["status"] = "PENDING_PRIMARY_SOURCE"

    sup_ids = sorted({
        normalize_id(s)
        for s in (binding.get("supporting_artifact_ids") or [])
        if s and normalize_id(s) != art_id
    })
    for sid in sup_ids:
        if sid not in captured:
            raise ValueError(f"supporting_artifact_id {sid} for {vid} not found in ledger")
        bound.add(sid)
    vector["supporting_artifact_ids"] = sup_ids
    vector["supporting_artifact_hashes"] = {sid: captured[sid]["sha256"] for sid in sup_ids}

    fams = list(vector.get("source_families") or [])
    for nf in (binding.get("add_source_families") or []):
        if nf and nf not in fams:
            fams.append(nf)
    vector["source_families"] = fams
    return vector, bound


def build_auto_ledger_stats_block(summary: dict) -> str:
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        AUTO_STATS_START,
        f"*Auto-generated from `Immutable_Ledger/*.meta.json` ({ts}, `ledger_binding_engine v2.0`). Curated notes outside these markers are never overwritten.*",
        "",
        "| Live Metric | Value |",
        "| :--- | ---: |",
        f"| **Clean Hashed Artifacts** | **{summary['total_clean_artifacts']}** (`{summary['total_mb']:.2f} MB`, `{summary['total_bytes']:,} B`) |",
        f"| **Historical `*_FAILED.meta.json` Audit Receipts** | {summary['failed_receipts']} |",
        f"| **Status (`PUBLIC_CAPTURE_UNAUTHENTICATED` / `VERIFIED`)** | `{summary['unauthenticated_count']}` / **`{summary['verified_count']}`** |",
        f"| **SHA-256 Mismatches / Missing Files / Non-PDF Headers** | `{len(summary['hash_mismatches'])}` / `{len(summary['missing_files'])}` / `{len(summary['bad_pdfs'])}` |",
        "",
        "| Artifact Prefix | Clean Count |",
        "| :--- | ---: |",
    ]
    for pfx, cnt in sorted(summary["by_prefix"].items()):
        lines.append(f"| `{pfx}` | {cnt} |")
    lines.append(AUTO_STATS_END)
    return "\n".join(lines)


def update_worklist_preserving_prose(worklist_path: Path, stats_block: str) -> None:
    if worklist_path.is_file():
        txt = worklist_path.read_text(encoding="utf-8")
        if AUTO_STATS_START in txt and AUTO_STATS_END in txt:
            pre = txt.split(AUTO_STATS_START, 1)[0]
            post = txt.split(AUTO_STATS_END, 1)[1]
            out = pre + stats_block + post
        else:
            out = txt.rstrip("\n") + "\n\n## Live Ledger Inventory (Auto-Generated)\n\n" + stats_block + "\n"
    else:
        out = (
            "# Honest Gaps & Archival Acquisition Worklist\n\n"
            "**Doctrine:** Missing records, bot-gated endpoints, and unquantified damage figures are logged transparently — never papered over or silently skipped.\n\n"
            "## Live Ledger Inventory (Auto-Generated)\n\n" + stats_block + "\n"
        )
    worklist_path.parent.mkdir(parents=True, exist_ok=True)
    worklist_path.write_text(out.replace("\r\n", "\n"), encoding="utf-8", newline="\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--cas-root", default=None)
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args()
    repo = Path(args.repo)
    cas = Path(args.cas_root) if args.cas_root else None
    s = scan_ledger_summary(repo / DEFAULT_LEDGER_REL, cas_root=cas)
    if not args.check_only:
        update_worklist_preserving_prose(repo / DEFAULT_WORKLIST_REL, build_auto_ledger_stats_block(s))
    print(json.dumps({
        "clean": s["total_clean_artifacts"],
        "unauth": s["unauthenticated_count"],
        "verified": s["verified_count"],
        "mismatches": len(s["hash_mismatches"]),
        "missing": len(s["missing_files"]),
        "bad_pdfs": len(s["bad_pdfs"]),
        "prefixes": dict(s["by_prefix"]),
    }, indent=2))


if __name__ == "__main__":
    main()
