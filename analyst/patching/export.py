"""Export and application utilities for verified security patches."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, List, Optional

from analyst.reasoning.patch_loop import PatchApplyError, apply_patch_to_text


def export_patches(
    verify_results: list[Any],
    output_dir: Path,
) -> dict[str, Any]:
    """Write verified patches as individual .diff files and compile a JSON manifest."""
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest_entries = []

    for r in verify_results:
        finding = getattr(r, "finding", None)
        diff = getattr(finding, "patch_diff", None)
        if diff:
            safe_slug = re.sub(r"\W+", "_", finding.file).strip("_")
            diff_filename = f"{finding.rule_id}_{safe_slug}_L{finding.line}.diff"
            diff_file = output_dir / diff_filename
            diff_file.write_text(diff, encoding="utf-8")

            manifest_entries.append({
                "rule_id": finding.rule_id,
                "file": finding.file,
                "line": finding.line,
                "diff_file": diff_filename,
                "patch_valid": getattr(r, "loop_status", "") == "ACCEPTED",
                "safe_to_autoapply": getattr(r, "safe_to_autoapply", True),
                "explanation": getattr(finding, "explanation", "") or "",
                "validation_gate": getattr(r, "validation_record", None),
            })

    manifest_payload = {
        "total_patches": len(manifest_entries),
        "validated_patches": len([e for e in manifest_entries if e["patch_valid"]]),
        "safe_to_autoapply": len([e for e in manifest_entries if e["safe_to_autoapply"] and e["patch_valid"]]),
        "patches": manifest_entries,
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest_payload, indent=2), encoding="utf-8")
    return manifest_payload


def apply_verified_patches(
    target_repo: Path,
    patches_dir: Path,
    dry_run: bool = False,
) -> tuple[int, list[str]]:
    """Apply patches with patch_valid=True and safe_to_autoapply=True to target_repo.
    
    Creates a backup copy (.orig) of each target file before writing changes.
    """
    manifest_path = patches_dir / "manifest.json"
    if not manifest_path.exists():
        return 0, [f"Manifest not found at {manifest_path}"]

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("patches", [])

    applied_count = 0
    logs = []

    for entry in entries:
        if not entry.get("patch_valid") or not entry.get("safe_to_autoapply"):
            logs.append(
                f"[SKIP - MANUAL REVIEW REQUIRED] {entry.get('file')}:{entry.get('line')} ({entry.get('rule_id')}): Not marked safe to auto-apply."
            )
            continue

        rel_file = entry.get("file")
        diff_file = patches_dir / entry.get("diff_file")
        if not diff_file.exists():
            logs.append(f"[SKIP] Diff file {diff_file} not found.")
            continue

        target_file = target_repo / rel_file
        if not target_file.exists():
            logs.append(f"[SKIP] Target file {target_file} does not exist.")
            continue

        diff_text = diff_file.read_text(encoding="utf-8")
        orig_content = target_file.read_text(encoding="utf-8")

        try:
            patched_content = apply_patch_to_text(orig_content, diff_text)
        except PatchApplyError as exc:
            logs.append(f"[FAILED] Could not apply patch to {rel_file}: {exc}")
            continue

        if dry_run:
            logs.append(f"[DRY-RUN] Would apply verified patch to {rel_file} ({entry.get('rule_id')}):\n{diff_text}")
            applied_count += 1
        else:
            # Create backup copy (.orig)
            backup_file = target_file.with_suffix(target_file.suffix + ".orig")
            if not backup_file.exists():
                backup_file.write_text(orig_content, encoding="utf-8")

            target_file.write_text(patched_content, encoding="utf-8")
            logs.append(f"[APPLIED] Successfully patched {rel_file} ({entry.get('rule_id')}) -> backup saved as {backup_file.name}")
            applied_count += 1

    return applied_count, logs

