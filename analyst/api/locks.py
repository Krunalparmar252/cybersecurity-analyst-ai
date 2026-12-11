"""
Per-repository file locking, stale-lock recovery, and atomic file helpers.
Protects against concurrent writers across both threads and separate processes.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

from filelock import FileLock, Timeout

DEFAULT_LOCK_TIMEOUT = float(os.environ.get("ANALYST_LOCK_TIMEOUT", "300"))


class RepoBusyError(RuntimeError):
    """Raised when a repository lock is currently held by another active operation."""

    def __init__(
        self,
        repo_key: str,
        owner: str = "unknown",
        job_id: str = "",
        action: str = "operation",
        started_at: float = 0.0,
    ):
        self.repo_key = repo_key
        self.owner = owner
        self.job_id = job_id
        self.action = action
        self.started_at = started_at
        msg = f"Repo busy: '{action}' started by {owner}"
        if job_id:
            msg += f" (job {job_id})"
        super().__init__(msg)

    def to_dict(self) -> dict:
        return {
            "owner": self.owner,
            "job_id": self.job_id,
            "action": self.action,
            "started_at": self.started_at,
            "repo": self.repo_key,
        }


def atomic_write_text(path: Path, content: str, encoding: str = "utf-8") -> None:
    """Write *content* to *path* atomically via a same-directory temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp_{uuid.uuid4().hex[:8]}")
    try:
        tmp_path.write_text(content, encoding=encoding)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def normalize_repo_key(target_repo: str) -> str:
    """Return a canonical key for a local path or git URL."""
    raw = (target_repo or "").strip()
    if raw.startswith(("http://", "https://", "git@", "ssh://")):
        return raw.rstrip("/").removesuffix(".git").lower()
    return str(Path(raw).resolve())


def _lock_paths(target_repo: str) -> tuple[Path, Path]:
    """Return (lock_file, meta_file) inside .analyst_cache/ for a local repo,
    or in system temp/api_runs for remote URLs."""
    raw = (target_repo or "").strip()
    if not raw.startswith(("http://", "https://", "git@", "ssh://")):
        p = Path(raw).resolve()
        if p.exists() and p.is_dir():
            cache_dir = p / ".analyst_cache"
            cache_dir.mkdir(parents=True, exist_ok=True)
            return cache_dir / "repo.lock", cache_dir / "repo.lock.meta"

    # Fallback for remote URLs or non-existent paths
    import hashlib
    digest = hashlib.sha256(normalize_repo_key(raw).encode("utf-8")).hexdigest()[:16]
    lock_dir = Path("api_runs") / "_locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    return lock_dir / f"{digest}.lock", lock_dir / f"{digest}.lock.meta"


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _read_lock_meta(meta_path: Path) -> Optional[dict]:
    if not meta_path.exists():
        return None
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def is_lock_stale(
    lock_path: Path,
    meta_path: Path,
    stale_timeout: float = DEFAULT_LOCK_TIMEOUT,
) -> bool:
    """Check if an existing lock is stale by timestamp or dead PID."""
    meta = _read_lock_meta(meta_path)
    now = time.time()
    if meta:
        started_at = float(meta.get("started_at", 0.0) or 0.0)
        if started_at > 0 and (now - started_at) > stale_timeout:
            return True
        pid = int(meta.get("pid", 0) or 0)
        if pid > 0 and not _is_pid_alive(pid):
            return True
        return False

    if lock_path.exists():
        try:
            age = now - lock_path.stat().st_mtime
            return age > stale_timeout
        except OSError:
            return False
    return False


def get_repo_lock_info(
    target_repo: str,
    stale_timeout: float = DEFAULT_LOCK_TIMEOUT,
) -> Optional[dict]:
    """Return active lock metadata if the repo is currently locked, else None."""
    if not target_repo:
        return None
    lock_path, meta_path = _lock_paths(target_repo)
    meta = _read_lock_meta(meta_path)
    if meta and not is_lock_stale(lock_path, meta_path, stale_timeout=stale_timeout):
        return meta
    return None


@contextmanager
def acquire_repo_lock(
    target_repo: str,
    owner: str = "local",
    job_id: str = "",
    action: str = "operation",
    wait_timeout: float = 0.0,
    stale_timeout: float = DEFAULT_LOCK_TIMEOUT,
) -> Iterator[dict]:
    """Acquire an exclusive per-repo lock.

    Recovers stale locks older than *stale_timeout* (or owned by a dead PID).
    Raises ``RepoBusyError`` immediately if held by an active writer.
    """
    repo_key = normalize_repo_key(target_repo)
    lock_path, meta_path = _lock_paths(target_repo)

    # Recover stale lock before attempting acquisition
    if is_lock_stale(lock_path, meta_path, stale_timeout=stale_timeout):
        for p in (meta_path, lock_path):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass

    flock = FileLock(str(lock_path), timeout=wait_timeout)
    try:
        flock.acquire()
    except Timeout:
        # Check once more if it became stale
        if is_lock_stale(lock_path, meta_path, stale_timeout=stale_timeout):
            for p in (meta_path, lock_path):
                try:
                    if p.exists():
                        p.unlink()
                except OSError:
                    pass
            try:
                flock.acquire()
            except Timeout:
                meta = _read_lock_meta(meta_path) or {}
                raise RepoBusyError(
                    repo_key=repo_key,
                    owner=str(meta.get("owner", "another user")),
                    job_id=str(meta.get("job_id", "")),
                    action=str(meta.get("action", "operation")),
                    started_at=float(meta.get("started_at", 0.0) or 0.0),
                )
        else:
            meta = _read_lock_meta(meta_path) or {}
            raise RepoBusyError(
                repo_key=repo_key,
                owner=str(meta.get("owner", "another user")),
                job_id=str(meta.get("job_id", "")),
                action=str(meta.get("action", "operation")),
                started_at=float(meta.get("started_at", 0.0) or 0.0),
            )

    meta = {
        "owner": owner,
        "job_id": job_id,
        "action": action,
        "started_at": time.time(),
        "pid": os.getpid(),
        "repo": repo_key,
    }
    try:
        atomic_write_text(meta_path, json.dumps(meta, indent=2))
        yield meta
    finally:
        try:
            if meta_path.exists():
                meta_path.unlink()
        except OSError:
            pass
        try:
            flock.release()
        except Exception:
            pass
