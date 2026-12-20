"""Shared pytest fixtures (temporary git repositories, generated test keys)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable

import pytest


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout.decode("utf-8").strip()


@pytest.fixture
def temp_repo(tmp_path: Path) -> Path:
    """Create a temporary initialized git repository with local user identity."""
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.name", "Test User")
    _git(repo_dir, "config", "user.email", "test@example.com")
    _git(repo_dir, "config", "core.autocrlf", "false")
    return repo_dir


@pytest.fixture
def commit_file(temp_repo: Path) -> Callable[[dict[str, str], str], str]:
    """Commit one or more files to ``temp_repo`` and return the new commit SHA."""

    def _commit(files: dict[str, str], message: str) -> str:
        for rel_path, content in files.items():
            target = temp_repo / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content.encode("utf-8"))
            _git(temp_repo, "add", rel_path)
        _git(temp_repo, "commit", "-m", message)
        return _git(temp_repo, "rev-parse", "HEAD")

    return _commit
