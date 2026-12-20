"""Git storage adapter.

Only this module invokes the ``git`` binary (via ``subprocess``).
Attestations are stored at ``refs/attestations/<full sha>`` and Rekor sidecars
at ``refs/transparency/<full sha>``.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ATTESTATIONS_REF_PREFIX = "refs/attestations/"
TRANSPARENCY_REF_PREFIX = "refs/transparency/"
ATTESTATIONS_REFSPEC = "refs/attestations/*:refs/attestations/*"
TRANSPARENCY_REFSPEC = "refs/transparency/*:refs/transparency/*"
_EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


class GitError(RuntimeError):
    """Raised when a git subprocess command fails."""


@dataclass(frozen=True)
class DiffStats:
    """Line and file change counts derived from ``git diff --numstat``."""

    lines_added: int
    files_changed: int


def _normalize_git_path(path: str) -> str:
    return path.replace("\\", "/").strip("/")


class Repo:
    """Thin wrapper around ``git -C <path>``."""

    def __init__(self, path: Path | str = ".") -> None:
        self.path = Path(path)

    def _run(
        self,
        args: list[str],
        *,
        input_bytes: bytes | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[bytes]:
        cmd = ["git", "-C", str(self.path), *args]
        proc = subprocess.run(
            cmd,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if check and proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise GitError(f"git {' '.join(args)} failed (exit {proc.returncode}): {stderr}")
        return proc

    def _run_text(self, args: list[str], *, check: bool = True) -> str:
        proc = self._run(args, check=check)
        return proc.stdout.decode("utf-8", errors="replace")

    def resolve(self, rev: str) -> str:
        """Resolve *rev* to a full 40-character (or 64-character) commit SHA."""
        return self._run_text(["rev-parse", "--verify", f"{rev}^{{commit}}"]).strip()

    def message(self, rev: str) -> str:
        """Return the full commit message for *rev*."""
        return self._run_text(["show", "-s", "--format=%B", rev])

    def trailers(self, rev: str) -> list[tuple[str, str]]:
        """Parse commit trailers using ``git interpret-trailers --parse``."""
        msg_bytes = self._run(["show", "-s", "--format=%B", rev]).stdout
        proc = self._run(["interpret-trailers", "--parse"], input_bytes=msg_bytes)
        text = proc.stdout.decode("utf-8", errors="replace")
        result: list[tuple[str, str]] = []
        for line in text.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            result.append((key.strip(), value.strip()))
        return result

    def parents(self, rev: str) -> list[str]:
        """Return parent commit SHAs for *rev*."""
        text = self._run_text(["show", "-s", "--format=%P", rev]).strip()
        return text.split() if text else []

    def subject(self, rev: str) -> str:
        """Return the commit subject line."""
        return self._run_text(["show", "-s", "--format=%s", rev]).strip()

    def author(self, rev: str) -> str:
        """Return the commit author formatted as ``Name <email>``."""
        return self._run_text(["show", "-s", "--format=%an <%ae>", rev]).strip()

    def commit_date(self, rev: str) -> str:
        """Return the ISO-8601 commit timestamp."""
        return self._run_text(["show", "-s", "--format=%cI", rev]).strip()

    def commits_in_range(self, rev_range: str) -> list[str]:
        """Return commit SHAs in *rev_range* (oldest to newest)."""
        text = self._run_text(["rev-list", "--reverse", rev_range]).strip()
        return text.splitlines() if text else []

    def file_at(self, rev: str, path: str) -> bytes | None:
        """Return raw committed blob bytes for *path* at *rev*, or ``None`` if absent."""
        norm = _normalize_git_path(path)
        proc = self._run(["cat-file", "-e", f"{rev}:{norm}"], check=False)
        if proc.returncode != 0:
            return None
        return self._run(["show", f"{rev}:{norm}"]).stdout

    def list_dir(self, rev: str, path: str) -> list[str]:
        """List entry names inside directory *path* at *rev*."""
        norm = _normalize_git_path(path)
        spec = f"{rev}:{norm}" if norm else rev
        proc = self._run(["ls-tree", "--name-only", spec], check=False)
        if proc.returncode != 0:
            return []
        text = proc.stdout.decode("utf-8", errors="replace").strip()
        return text.splitlines() if text else []

    def _diff_base(self, rev: str) -> str:
        parent_shas = self.parents(rev)
        return parent_shas[0] if parent_shas else _EMPTY_TREE_SHA

    def changed_paths(self, rev: str) -> list[str]:
        """Return changed file paths (forward slashes) for commit *rev*."""
        base = self._diff_base(rev)
        text = self._run_text(["diff", "--name-only", base, rev]).strip()
        if not text:
            return []
        return [_normalize_git_path(line) for line in text.splitlines() if line.strip()]

    def diff_stats(self, rev: str) -> DiffStats:
        """Compute lines added and files changed from ``git diff --numstat``."""
        base = self._diff_base(rev)
        text = self._run_text(["diff", "--numstat", base, rev]).strip()
        if not text:
            return DiffStats(lines_added=0, files_changed=0)
        lines_added = 0
        files_changed = 0
        for line in text.splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            files_changed += 1
            added_str = parts[0]
            if added_str != "-":
                lines_added += int(added_str)
        return DiffStats(lines_added=lines_added, files_changed=files_changed)

    def added_lines(self, rev: str) -> list[str]:
        """Return added line contents (without leading ``+``) for commit *rev*."""
        base = self._diff_base(rev)
        text = self._run_text(["diff", "-U0", base, rev])
        added: list[str] = []
        for line in text.splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                added.append(line[1:])
        return added

    def _write_json_ref(self, ref_name: str, data: dict[str, Any]) -> str:
        payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        blob_sha = (
            self._run(["hash-object", "-w", "--stdin"], input_bytes=payload)
            .stdout.decode("ascii")
            .strip()
        )
        self._run(["update-ref", ref_name, blob_sha])
        return blob_sha

    def _read_json_ref(self, ref_name: str) -> dict[str, Any] | None:
        proc = self._run(["cat-file", "-e", ref_name], check=False)
        if proc.returncode != 0:
            return None
        raw = self._run(["show", ref_name]).stdout
        return json.loads(raw.decode("utf-8"))

    def write_attestation(self, commit_sha: str, envelope: dict[str, Any]) -> str:
        """Store DSSE JSON via ``hash-object`` + ``update-ref`` and return blob SHA."""
        sha = self.resolve(commit_sha)
        return self._write_json_ref(f"{ATTESTATIONS_REF_PREFIX}{sha}", envelope)

    def read_attestation(self, commit_sha: str) -> dict[str, Any] | None:
        """Read the DSSE envelope for *commit_sha*, or ``None`` if missing."""
        sha = self.resolve(commit_sha)
        return self._read_json_ref(f"{ATTESTATIONS_REF_PREFIX}{sha}")

    def write_transparency(self, commit_sha: str, entry: dict[str, Any]) -> str:
        """Store Rekor sidecar JSON at ``refs/transparency/<sha>`` and return blob SHA."""
        sha = self.resolve(commit_sha)
        return self._write_json_ref(f"{TRANSPARENCY_REF_PREFIX}{sha}", entry)

    def read_transparency(self, commit_sha: str) -> dict[str, Any] | None:
        """Read the Rekor sidecar for *commit_sha*, or ``None`` if missing."""
        sha = self.resolve(commit_sha)
        return self._read_json_ref(f"{TRANSPARENCY_REF_PREFIX}{sha}")

    def list_attested(self) -> list[str]:
        """Return all commit SHAs that have an attestation ref."""
        text = self._run_text(
            ["for-each-ref", "--format=%(refname)", ATTESTATIONS_REF_PREFIX]
        ).strip()
        if not text:
            return []
        return [
            line.removeprefix(ATTESTATIONS_REF_PREFIX)
            for line in text.splitlines()
            if line.startswith(ATTESTATIONS_REF_PREFIX)
        ]

    def _list_refs(self, prefix: str) -> list[str]:
        text = self._run_text(["for-each-ref", "--format=%(refname)", prefix]).strip()
        return text.splitlines() if text else []

    def push(self, remote: str = "origin") -> None:
        """Push ``refs/attestations/*`` and ``refs/transparency/*`` to *remote*."""
        refspecs: list[str] = []
        if self._list_refs(ATTESTATIONS_REF_PREFIX):
            refspecs.append(ATTESTATIONS_REFSPEC)
        if self._list_refs(TRANSPARENCY_REF_PREFIX):
            refspecs.append(TRANSPARENCY_REFSPEC)
        if not refspecs:
            return
        self._run(["push", remote, *refspecs])

    def fetch(self, remote: str = "origin") -> None:
        """Fetch ``refs/attestations/*`` and ``refs/transparency/*`` from *remote*."""
        ls_out = self._run_text(
            ["ls-remote", "--refs", remote, "refs/attestations/*", "refs/transparency/*"]
        ).strip()
        if not ls_out:
            return
        refspecs: list[str] = []
        if "refs/attestations/" in ls_out:
            refspecs.append(ATTESTATIONS_REFSPEC)
        if "refs/transparency/" in ls_out:
            refspecs.append(TRANSPARENCY_REFSPEC)
        if refspecs:
            self._run(["fetch", remote, *refspecs])
