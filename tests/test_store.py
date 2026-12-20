"""Phase 2 tests: git storage adapter (store.Repo)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable

from lineage.store import DiffStats, Repo


def test_attestation_write_read_and_missing(
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    sha = commit_file({"hello.py": "print('hi')\n"}, "feat: initial commit")
    repo = Repo(temp_repo)

    assert repo.read_attestation(sha) is None
    assert repo.list_attested() == []

    envelope = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": "e30=",
        "signatures": [{"keyid": "abc", "sig": "ZGVm"}],
    }
    blob_sha = repo.write_attestation("HEAD", envelope)
    assert len(blob_sha) == 40
    assert repo.read_attestation(sha) == envelope
    assert repo.list_attested() == [sha]


def test_transparency_write_read_and_missing(
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    sha = commit_file({"a.txt": "line1\n"}, "feat: add a")
    repo = Repo(temp_repo)

    assert repo.read_transparency(sha) is None

    entry = {
        "logUrl": "https://rekor.sigstore.dev",
        "logIndex": 123456,
        "uuid": "deadbeef",
        "integratedTime": 1765540800,
        "inclusionProof": {"logIndex": 123456},
    }
    repo.write_transparency(sha, entry)
    assert repo.read_transparency(sha) == entry


def test_metadata_and_trailers(
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    first = commit_file({"README.md": "# demo\n"}, "chore: init")
    second = commit_file(
        {"src/app.py": "x = 1\ny = 2\n"},
        "feat: add app\n\nAI-Assisted: true\nCo-Authored-By: Claude <noreply@anthropic.com>",
    )
    repo = Repo(temp_repo)

    assert repo.resolve("HEAD") == second
    assert repo.parents(first) == []
    assert repo.parents(second) == [first]
    assert repo.subject(second) == "feat: add app"
    assert repo.author(second) == "Test User <test@example.com>"
    assert "T" in repo.commit_date(second)
    assert "AI-Assisted: true" in repo.message(second)
    assert repo.trailers(second) == [
        ("AI-Assisted", "true"),
        ("Co-Authored-By", "Claude <noreply@anthropic.com>"),
    ]
    assert repo.commits_in_range(f"{first}..{second}") == [second]


def test_file_at_list_dir_and_diff_stats(
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    first = commit_file({"src/a.py": "a = 1\nb = 2\n", "src/b.py": "c = 3\n"}, "feat: initial")
    second = commit_file(
        {"src/a.py": "a = 1\nb = 20\nd = 4\n", "notes.md": "hello\nworld\n"},
        "feat: update",
    )
    repo = Repo(temp_repo)

    assert repo.file_at(first, "src/a.py") == b"a = 1\nb = 2\n"
    assert repo.file_at(first, r"src\b.py") == b"c = 3\n"
    assert repo.file_at(first, "missing.py") is None
    assert sorted(repo.list_dir(first, "src")) == ["a.py", "b.py"]
    assert repo.list_dir(first, "nonexistent") == []

    assert repo.diff_stats(first) == DiffStats(lines_added=3, files_changed=2)
    assert repo.diff_stats(second) == DiffStats(lines_added=4, files_changed=2)
    assert sorted(repo.changed_paths(second)) == ["notes.md", "src/a.py"]


def test_push_and_fetch_both_ref_namespaces(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    sha = commit_file({"file.py": "print(1)\n"}, "feat: commit")
    repo = Repo(temp_repo)

    envelope = {"payloadType": "application/vnd.in-toto+json", "payload": "e30=", "signatures": []}
    entry = {"logUrl": "https://rekor.sigstore.dev", "logIndex": 1, "uuid": "u1"}
    repo.write_attestation(sha, envelope)
    repo.write_transparency(sha, entry)

    bare_dir = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_dir)], check=True, stdout=subprocess.PIPE)
    subprocess.run(["git", "-C", str(temp_repo), "remote", "add", "origin", str(bare_dir)], check=True)
    subprocess.run(["git", "-C", str(temp_repo), "push", "-u", "origin", "main"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    repo.push("origin")

    clone_dir = tmp_path / "clone"
    subprocess.run(["git", "clone", str(bare_dir), str(clone_dir)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    cloned_repo = Repo(clone_dir)

    assert cloned_repo.read_attestation(sha) is None
    assert cloned_repo.read_transparency(sha) is None

    cloned_repo.fetch("origin")
    assert cloned_repo.read_attestation(sha) == envelope
    assert cloned_repo.read_transparency(sha) == entry
