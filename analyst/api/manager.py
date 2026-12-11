"""
Job manager for executing background review scans asynchronously.
Tracks job status, stores output in api_runs/<job_id>/, and manages
WebSocket progress broadcasting.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import WebSocket

from analyst.api.locks import RepoBusyError, acquire_repo_lock, atomic_write_text


@dataclass
class Job:
    job_id: str
    target_repo: str
    engine: str
    status: str  # "queued" | "running" | "completed" | "failed"
    created_at: float
    output_dir: str
    owner: str = "local"
    queue_position: int = 0
    completed_at: Optional[float] = None
    result_summary: Optional[dict] = None
    error: Optional[str] = None
    messages: List[dict] = field(default_factory=list)
    applied_fix_ids: List[str] = field(default_factory=list)
    file_hashes: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class JobManager:
    def __init__(
        self,
        base_output_dir: str = "api_runs",
        max_concurrent_scans: Optional[int] = None,
    ):
        self.base_output_dir = Path(base_output_dir)
        self.base_output_dir.mkdir(parents=True, exist_ok=True)
        self._jobs: Dict[str, Job] = {}
        self._jobs_lock = threading.RLock()
        self._findings_cache: Dict[str, tuple] = {}
        self._websockets: Dict[str, List[WebSocket]] = {}
        limit = max_concurrent_scans or int(os.environ.get("ANALYST_MAX_CONCURRENT_SCANS", "3"))
        self._max_concurrent_scans = max(1, limit)
        self._scan_semaphore = threading.Semaphore(self._max_concurrent_scans)
        self._waiting_queue: List[str] = []
        self._executor = ThreadPoolExecutor(max_workers=max(4, self._max_concurrent_scans + 2))
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def set_loop(self, loop: asyncio.AbstractEventLoop):
        self._loop = loop

    def _get_loop(self) -> Optional[asyncio.AbstractEventLoop]:
        if self._loop and self._loop.is_running():
            return self._loop
        try:
            loop = asyncio.get_running_loop()
            if loop.is_running():
                self._loop = loop
                return loop
        except RuntimeError:
            pass
        return self._loop

    def _save_job_state(self, job: Job) -> None:
        try:
            state_path = Path(job.output_dir) / "job_state.json"
            atomic_write_text(state_path, json.dumps(job.to_dict(), indent=2))
        except Exception:
            pass

    def _update_queue_positions(self) -> None:
        with self._jobs_lock:
            for idx, q_id in enumerate(self._waiting_queue):
                q_job = self._jobs.get(q_id)
                if q_job and q_job.status == "queued":
                    q_job.queue_position = idx + 1

    def create_job(
        self,
        target_repo: str,
        engine: str = "graph",
        owner: str = "local",
    ) -> Job:
        job_id = f"job_{int(time.time())}_{uuid.uuid4().hex[:6]}"
        job_dir = self.base_output_dir / job_id
        job_dir.mkdir(parents=True, exist_ok=True)

        with self._jobs_lock:
            self._waiting_queue.append(job_id)
            pos = len(self._waiting_queue)
            job = Job(
                job_id=job_id,
                target_repo=target_repo,
                engine=engine if engine in {"linear", "graph"} else "graph",
                status="queued",
                created_at=time.time(),
                output_dir=str(job_dir),
                owner=owner or "local",
                queue_position=pos,
            )
            self._jobs[job_id] = job
            self._websockets[job_id] = []
            self._save_job_state(job)

        # Submit task to background thread pool
        self._executor.submit(self._run_job_bg, job_id)
        return job

    def get_job(self, job_id: str) -> Optional[Job]:
        with self._jobs_lock:
            return self._jobs.get(job_id)

    def list_jobs(self) -> List[dict]:
        with self._jobs_lock:
            return [j.to_dict() for j in self._jobs.values()]

    def register_websocket(self, job_id: str, ws: WebSocket):
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass
        if job_id not in self._websockets:
            self._websockets[job_id] = []
        self._websockets[job_id].append(ws)

    def unregister_websocket(self, job_id: str, ws: WebSocket):
        if job_id in self._websockets and ws in self._websockets[job_id]:
            self._websockets[job_id].remove(ws)

    def _broadcast_to_ws(self, job_id: str, data: dict):
        sockets = list(self._websockets.get(job_id, []))
        if not sockets:
            return

        loop = self._get_loop()
        if not loop or not loop.is_running():
            return

        message_text = json.dumps(data)

        async def _send_all():
            dead = []
            for ws in sockets:
                try:
                    await ws.send_text(message_text)
                except Exception:
                    dead.append(ws)
            for ws in dead:
                self.unregister_websocket(job_id, ws)

        try:
            asyncio.run_coroutine_threadsafe(_send_all(), loop)
        except Exception:
            pass

    def _load_manifest_hashes(self, artifact_dir: Path, target_repo: str) -> Dict[str, str]:
        manifest_file = artifact_dir / "ingestion_manifest.json"
        hashes: Dict[str, str] = {}
        if manifest_file.exists():
            try:
                data = json.loads(manifest_file.read_text(encoding="utf-8"))
                for entry in data.get("files", []):
                    p = entry.get("path")
                    h = entry.get("sha256")
                    if p and h:
                        hashes[p] = h
            except Exception:
                pass
        if not hashes and target_repo:
            try:
                from analyst.ingestion.scan_cache import compute_repo_file_hashes
                hashes = compute_repo_file_hashes(target_repo)
            except Exception:
                pass
        return hashes

    def _run_job_bg(self, job_id: str):
        with self._jobs_lock:
            job = self._jobs.get(job_id)
        if not job:
            return

        with self._scan_semaphore:
            with self._jobs_lock:
                if job_id in self._waiting_queue:
                    self._waiting_queue.remove(job_id)
                self._update_queue_positions()
                job.status = "running"
                job.queue_position = 0
                self._save_job_state(job)

            self._broadcast_to_ws(job_id, {"event": "status_change", "status": "running"})

            output_report = Path(job.output_dir) / "report.md"
            artifact_dir = Path(job.output_dir) / "artifacts"
            artifact_dir.mkdir(parents=True, exist_ok=True)

            def on_stage_start(stage_name: str):
                self._broadcast_to_ws(
                    job_id,
                    {"event": "stage_start", "stage": stage_name}
                )

            def on_stage_done(stage_name: str):
                self._broadcast_to_ws(
                    job_id,
                    {"event": "stage_done", "stage": stage_name}
                )

            def on_message(msg_dict: dict):
                with self._jobs_lock:
                    job.messages.append(msg_dict)
                self._broadcast_to_ws(job_id, {"event": "progress", "message": msg_dict})

            def on_finding_verified(res_dict: dict):
                self._broadcast_to_ws(
                    job_id,
                    {"event": "finding_verified", "finding": res_dict}
                )

            try:
                with acquire_repo_lock(
                    job.target_repo,
                    owner=job.owner,
                    job_id=job.job_id,
                    action="scan",
                ):
                    if job.engine == "graph":
                        from analyst.orchestrator.graph import run_pipeline_graph
                        res = run_pipeline_graph(
                            repo_path=job.target_repo,
                            output_path=str(output_report),
                            artifact_dir=str(artifact_dir),
                            on_stage_start=on_stage_start,
                            on_stage_done=on_stage_done,
                            on_message=on_message,
                            on_finding_verified=on_finding_verified,
                        )
                    else:
                        from analyst.orchestrator.pipeline import run_pipeline
                        res = run_pipeline(
                            repo_path=job.target_repo,
                            output_path=str(output_report),
                            artifact_dir=str(artifact_dir),
                            on_stage_start=on_stage_start,
                            on_stage_done=on_stage_done,
                            on_message=on_message,
                            on_finding_verified=on_finding_verified,
                        )

                scanned_hashes = self._load_manifest_hashes(artifact_dir, job.target_repo)
                with self._jobs_lock:
                    job.file_hashes = scanned_hashes
                    job.status = "completed"
                    job.completed_at = time.time()
                    job.result_summary = {
                        "status": res.status,
                        "confirmed_count": res.confirmed_count,
                        "rejected_count": res.rejected_count,
                        "escalated_count": res.escalated_count,
                        "duration_seconds": res.duration_seconds,
                    }
                    self._save_job_state(job)
                self._broadcast_to_ws(
                    job_id,
                    {
                        "event": "status_change",
                        "status": "completed",
                        "summary": job.result_summary,
                    },
                )
            except Exception as exc:
                with self._jobs_lock:
                    job.status = "failed"
                    job.completed_at = time.time()
                    job.error = str(exc)
                    self._save_job_state(job)
                self._broadcast_to_ws(
                    job_id,
                    {"event": "status_change", "status": "failed", "error": str(exc)},
                )

    def _is_finding_applied(self, job: Job, f: dict, idx: int) -> bool:
        applied = set(job.applied_fix_ids)
        if not applied:
            return False
        candidates = {
            f.get("id"),
            f.get("finding_id"),
            f.get("rule_id"),
            f"{f.get('rule_id')}:{f.get('file')}:{f.get('line')}",
            f"{f.get('file')}:{f.get('line')}",
            str(idx),
            f"fnd_{idx}",
        }
        return any(c and c in applied for c in candidates)

    def get_findings(self, job_id: str) -> dict:
        job = self.get_job(job_id)
        if not job:
            return {}

        artifacts_dir = Path(job.output_dir) / "artifacts"
        confirmed_path = artifacts_dir / "confirmed_findings.json"
        candidate_path = artifacts_dir / "candidate_findings.json"

        c_mtime = confirmed_path.stat().st_mtime if confirmed_path.exists() else 0.0
        cand_mtime = candidate_path.stat().st_mtime if candidate_path.exists() else 0.0
        cache_sig = (c_mtime, cand_mtime, len(job.applied_fix_ids))
        cached = self._findings_cache.get(job_id)
        if cached and cached[0] == cache_sig:
            return cached[1]

        confirmed = []
        candidates = []

        if confirmed_path.exists():
            try:
                with open(confirmed_path, "r", encoding="utf-8") as f:
                    confirmed = json.load(f)
            except Exception:
                pass

        for idx, item in enumerate(confirmed):
            if isinstance(item, dict):
                item["applied"] = self._is_finding_applied(job, item, idx)

        if candidate_path.exists():
            try:
                with open(candidate_path, "r", encoding="utf-8") as f:
                    candidates = json.load(f)
            except Exception:
                pass

        result = {"confirmed": confirmed, "candidates": candidates}
        self._findings_cache[job_id] = (cache_sig, result)
        return result

    def get_fixes(self, job_id: str) -> List[dict]:
        job = self.get_job(job_id)
        if not job:
            return []
        findings_data = self.get_findings(job_id)
        confirmed = findings_data.get("confirmed", [])
        fixes = []
        for idx, f in enumerate(confirmed):
            if f.get("confirmed") and f.get("patch_diff"):
                f_id = f.get("id") or f.get("finding_id") or f"fnd_{idx}"
                fixes.append(
                    {
                        "id": f_id,
                        "finding_id": f_id,
                        "rule_id": f.get("rule_id"),
                        "vuln_class": f.get("vuln_class"),
                        "file": f.get("file"),
                        "line": f.get("line"),
                        "severity": f.get("severity"),
                        "explanation": f.get("explanation"),
                        "patch_diff": f.get("patch_diff"),
                        "loop_status": f.get("loop_status"),
                        "confidence": f.get("confidence"),
                        "applied": self._is_finding_applied(job, f, idx),
                    }
                )
        return fixes

    def _find_fix(self, fixes: List[dict], finding_id: str) -> Optional[dict]:
        # 1. Exact ID, composite key, or rule_id match
        for fix in fixes:
            if fix.get("id") == finding_id or fix.get("finding_id") == finding_id:
                return fix
        for fix in fixes:
            composite = f"{fix.get('rule_id')}:{fix.get('file')}:{fix.get('line')}"
            if composite == finding_id or f"{fix.get('file')}:{fix.get('line')}" == finding_id:
                return fix
        for fix in fixes:
            if fix.get("rule_id") == finding_id:
                return fix

        # 2. Integer or fnd_ index fallback
        if finding_id.isdigit():
            i = int(finding_id)
            if 0 <= i < len(fixes):
                return fixes[i]
        if finding_id.startswith("fnd_") and finding_id[4:].isdigit():
            i = int(finding_id[4:])
            if 0 <= i < len(fixes):
                return fixes[i]
        return None

    def _next_backup_path(self, file_path: Path) -> Path:
        base_bak = file_path.with_suffix(file_path.suffix + ".orig")
        if not base_bak.exists():
            return base_bak
        idx = 1
        while True:
            numbered = file_path.with_name(f"{base_bak.name}.{idx}")
            if not numbered.exists():
                return numbered
            idx += 1

    def apply_fix(
        self,
        job_id: str,
        finding_id: str,
        target_dir: Optional[str] = None,
        owner: str = "local",
        _lock_held: bool = False,
    ) -> dict:
        job = self.get_job(job_id)
        if not job:
            return {"success": False, "file": "", "rule_id": "", "backup": None, "error": "Job not found"}

        target_path_str = target_dir or job.target_repo
        if not target_path_str:
            return {
                "success": False,
                "file": "",
                "rule_id": "",
                "backup": None,
                "error": "Target repository path is empty or not specified.",
            }

        target = Path(target_path_str).resolve()
        if not target.exists() or not target.is_dir():
            return {
                "success": False,
                "file": "",
                "rule_id": "",
                "backup": None,
                "error": f"Target repository '{target}' is not an accessible local directory. "
                         "For remote git URLs, clone locally before applying or download the unified diff.",
            }

        if not _lock_held:
            try:
                with acquire_repo_lock(str(target), owner=owner, job_id=job_id, action="apply"):
                    return self.apply_fix(
                        job_id,
                        finding_id,
                        target_dir=str(target),
                        owner=owner,
                        _lock_held=True,
                    )
            except RepoBusyError as exc:
                return {
                    "success": False,
                    "status_code": 409,
                    "file": "",
                    "rule_id": "",
                    "backup": None,
                    "error": str(exc),
                    "lock": exc.to_dict(),
                }

        from analyst.reasoning.patch_loop import _parse_hunks, apply_patch_to_text, PatchApplyError

        fixes = self.get_fixes(job_id)
        fix = self._find_fix(fixes, finding_id)
        if not fix:
            return {
                "success": False,
                "file": "",
                "rule_id": "",
                "backup": None,
                "error": f"Finding '{finding_id}' not found or has no applicable patch diff.",
            }

        diff = fix.get("patch_diff")
        rel_file = fix.get("file")
        rule_id = fix.get("rule_id", "")
        if not diff or not rel_file:
            return {
                "success": False,
                "file": rel_file or "",
                "rule_id": rule_id,
                "backup": None,
                "error": "No patch diff available for finding.",
            }

        file_path = target / rel_file
        if not file_path.exists():
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "backup": None,
                "error": f"Target file '{rel_file}' does not exist on disk in {target}",
            }

        try:
            raw_bytes = file_path.read_bytes()
            original = raw_bytes.decode("utf-8")
        except Exception as e:
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "backup": None,
                "error": f"Failed to read file '{rel_file}': {e}",
            }

        bak_path = file_path.with_suffix(file_path.suffix + ".orig")

        # Check for idempotency: if the patch hunks are already reflected in the file
        hunks = _parse_hunks(diff)
        if not hunks:
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "backup": None,
                "error": "No applicable hunks found in patch_diff.",
            }

        all_applied = True
        for old_lines, new_lines in hunks:
            old_block = "\n".join(old_lines)
            new_block = "\n".join(new_lines)
            if old_block and old_block in original:
                all_applied = False
                break
            if new_block and new_block not in original:
                all_applied = False
                break

        if all_applied:
            with self._jobs_lock:
                if finding_id not in job.applied_fix_ids:
                    job.applied_fix_ids.append(finding_id)
                self._save_job_state(job)
            return {
                "success": True,
                "file": rel_file,
                "rule_id": rule_id,
                "backup": bak_path.name if bak_path.exists() else None,
                "error": None,
                "note": "Patch already applied to file.",
            }

        # Stale file check before patching
        expected_hash = job.file_hashes.get(rel_file)
        if not expected_hash:
            manifest_hashes = self._load_manifest_hashes(
                Path(job.output_dir) / "artifacts", str(target)
            )
            expected_hash = manifest_hashes.get(rel_file)
        if expected_hash:
            actual_hash = hashlib.sha256(raw_bytes).hexdigest()
            if actual_hash != expected_hash:
                return {
                    "success": False,
                    "file": rel_file,
                    "rule_id": rule_id,
                    "backup": None,
                    "error_code": "FILE_CHANGED_SINCE_SCAN",
                    "error": f"FILE_CHANGED_SINCE_SCAN: '{rel_file}' changed on disk since the scan. Re-scan before applying.",
                }

        try:
            patched = apply_patch_to_text(original, diff)
        except PatchApplyError as exc:
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "backup": None,
                "error": str(exc),
            }
        except Exception as exc:
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "backup": None,
                "error": str(exc),
            }

        if patched == original:
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "backup": None,
                "error": "Patch produced zero changes to the file.",
            }

        # Numbered / one-time .orig backup (atomic write)
        chosen_bak = self._next_backup_path(file_path)
        atomic_write_text(chosen_bak, original)

        # Atomic write (temp file + os.replace)
        try:
            atomic_write_text(file_path, patched)
        except Exception as exc:
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "backup": None,
                "error": f"Failed to write patched file atomically: {exc}",
            }

        with self._jobs_lock:
            if finding_id not in job.applied_fix_ids:
                job.applied_fix_ids.append(finding_id)
            job.file_hashes[rel_file] = hashlib.sha256(patched.encode("utf-8")).hexdigest()
            self._save_job_state(job)

        # Invalidate scan cache entry for the patched file so incremental
        # re-scans never carry forward stale findings for this file.
        try:
            from analyst.ingestion.scan_cache import invalidate_files
            invalidate_files(target, [rel_file])
        except Exception:
            pass

        remaining_violations = self._recheck_patched_file(target, rel_file)

        return {
            "success": True,
            "file": rel_file,
            "rule_id": rule_id,
            "backup": chosen_bak.name,
            "error": None,
            "remaining_violations": remaining_violations,
        }

    def _recheck_patched_file(self, target: Path, rel_file: str) -> List[dict]:
        """Run a targeted rule check on only the patched file."""
        try:
            from tree_sitter_languages import get_parser
            from analyst.detection.engine import run_detection
            from analyst.ingestion.manifest import (
                FileEntry,
                IngestionManifest,
                IngestionResult,
                _detect_language,
                _sha256_of,
            )

            file_path = (target / rel_file).resolve()
            if not file_path.exists() or not file_path.is_file():
                return []

            raw = file_path.read_bytes()
            lang = _detect_language(file_path)
            entry = FileEntry(
                path=rel_file,
                language=lang,
                size_bytes=len(raw),
                sha256=_sha256_of(raw),
                parsed=False,
            )
            asts = {}
            if lang:
                try:
                    asts[rel_file] = get_parser(lang).parse(raw)
                    entry.parsed = True
                except Exception as exc:
                    entry.parse_error = str(exc)

            ing = IngestionResult(
                manifest=IngestionManifest(repo_root=str(target), files=[entry]),
                asts=asts,
                sources={rel_file: raw},
            )
            candidates = run_detection(ing, workers=1)
            return [
                {
                    "rule_id": c.rule_id,
                    "vuln_class": c.vuln_class,
                    "file": c.file,
                    "line": c.line,
                }
                for c in candidates
            ]
        except Exception:
            return []

    def apply_fixes(
        self,
        job_id: str,
        target_dir: Optional[str] = None,
        owner: str = "local",
    ) -> dict:
        job = self.get_job(job_id)
        if not job:
            return {"success": False, "error": "Job not found", "applied_count": 0, "failed_count": 0, "applied": [], "failed": []}

        target_path_str = target_dir or job.target_repo
        if not target_path_str:
            return {
                "success": False,
                "error": "Target repository path is empty or not specified.",
                "applied_count": 0,
                "failed_count": 0,
                "applied": [],
                "failed": [],
            }

        target = Path(target_path_str).resolve()
        if not target.exists() or not target.is_dir():
            return {
                "success": False,
                "error": f"Target repository '{target}' is not an accessible local directory. "
                         "For remote git URLs, clone locally before applying or download the unified diff.",
                "applied_count": 0,
                "failed_count": 0,
                "applied": [],
                "failed": [],
            }

        try:
            with acquire_repo_lock(str(target), owner=owner, job_id=job_id, action="apply"):
                fixes = self.get_fixes(job_id)
                applied = []
                failed = []

                for idx, fix in enumerate(fixes):
                    f_id = fix.get("id") or str(idx)
                    res = self.apply_fix(
                        job_id,
                        f_id,
                        target_dir=str(target),
                        owner=owner,
                        _lock_held=True,
                    )
                    if res.get("success"):
                        applied.append(res)
                    else:
                        failed.append(
                            {
                                "file": res.get("file") or fix.get("file"),
                                "reason": res.get("error") or "Failed to apply fix",
                                "error_code": res.get("error_code"),
                            }
                        )

                return {
                    "success": len(applied) > 0,
                    "target": str(target),
                    "applied_count": len(applied),
                    "failed_count": len(failed),
                    "applied": applied,
                    "failed": failed,
                }
        except RepoBusyError as exc:
            return {
                "success": False,
                "status_code": 409,
                "error": str(exc),
                "lock": exc.to_dict(),
                "applied_count": 0,
                "failed_count": 0,
                "applied": [],
                "failed": [],
            }

    def get_diff_preview(self, job_id: str, finding_id: str, target_dir: Optional[str] = None) -> dict:
        from analyst.reasoning.patch_loop import apply_patch_to_text, PatchApplyError
        job = self.get_job(job_id)
        if not job:
            return {"success": False, "error": "Job not found"}

        target_path_str = target_dir or job.target_repo
        if not target_path_str:
            return {"success": False, "error": "Target repository path is empty or not specified."}

        target = Path(target_path_str).resolve()
        if not target.exists() or not target.is_dir():
            return {
                "success": False,
                "error": f"Target repository '{target}' is not an accessible local directory.",
            }

        fixes = self.get_fixes(job_id)
        fix = self._find_fix(fixes, finding_id)
        if not fix:
            return {"success": False, "error": f"Finding '{finding_id}' not found."}

        diff = fix.get("patch_diff", "")
        rel_file = fix.get("file", "")
        rule_id = fix.get("rule_id", "")
        file_path = target / rel_file
        if not file_path.exists():
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "diff": diff,
                "dry_run_success": False,
                "error": f"Target file '{rel_file}' does not exist on disk in {target}.",
            }

        try:
            original = file_path.read_text(encoding="utf-8")
            apply_patch_to_text(original, diff)
            return {
                "success": True,
                "file": rel_file,
                "rule_id": rule_id,
                "diff": diff,
                "dry_run_success": True,
                "error": None,
            }
        except PatchApplyError as exc:
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "diff": diff,
                "dry_run_success": False,
                "error": str(exc),
            }
        except Exception as exc:
            return {
                "success": False,
                "file": rel_file,
                "rule_id": rule_id,
                "diff": diff,
                "dry_run_success": False,
                "error": str(exc),
            }

    def revert_fixes(
        self,
        job_id: str,
        target_dir: Optional[str] = None,
        owner: str = "local",
    ) -> dict:
        job = self.get_job(job_id)
        if not job:
            return {"success": False, "error": "Job not found"}

        target_path_str = target_dir or job.target_repo
        if not target_path_str:
            return {"success": False, "error": "Target repository path is empty or not specified."}

        target = Path(target_path_str).resolve()
        if not target.exists() or not target.is_dir():
            return {
                "success": False,
                "error": f"Target repository '{target}' is not an accessible local directory.",
            }

        try:
            with acquire_repo_lock(str(target), owner=owner, job_id=job_id, action="revert"):
                reverted = []
                # Restore base .orig backups first (original state) and clean up any numbered .orig.*
                for orig_file in sorted(target.rglob("*.orig")):
                    dest_file = orig_file.with_name(orig_file.name[:-5])
                    try:
                        atomic_write_text(dest_file, orig_file.read_text(encoding="utf-8"))
                        orig_file.unlink()
                        reverted.append(str(dest_file.relative_to(target)))
                    except Exception:
                        pass

                for extra_bak in target.rglob("*.orig.*"):
                    try:
                        extra_bak.unlink()
                    except OSError:
                        pass

                with self._jobs_lock:
                    job.applied_fix_ids = []
                    self._save_job_state(job)

                return {
                    "success": len(reverted) > 0,
                    "reverted_count": len(reverted),
                    "reverted": reverted,
                }
        except RepoBusyError as exc:
            return {
                "success": False,
                "status_code": 409,
                "error": str(exc),
                "lock": exc.to_dict(),
            }

    def get_report(self, job_id: str) -> str:
        job = self.get_job(job_id)
        if not job:
            return ""
        report_file = Path(job.output_dir) / "report.md"
        if report_file.exists():
            return report_file.read_text(encoding="utf-8")
        return ""

    def get_diagram(self, job_id: str) -> str:
        try:
            from analyst.orchestrator.graph import get_graph
            g = get_graph()
            if hasattr(g, "get_graph"):
                return g.get_graph().draw_mermaid()
            elif hasattr(g, "draw_mermaid"):
                return g.draw_mermaid()
            return "graph TD\n  INGEST --> DETECT\n  DETECT --> REASON\n  REASON --> REPORT"
        except Exception:
            return "graph TD\n  INGEST --> DETECT\n  DETECT --> REASON\n  REASON --> REPORT"


GLOBAL_JOB_MANAGER = JobManager()
