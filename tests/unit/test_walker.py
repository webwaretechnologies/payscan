import os

import pytest

from payscan.core.walker import collect_targets


def _touch(path, content="x = 1\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_collects_supported_files_and_skips_defaults(tmp_path):
    _touch(tmp_path / "app.py")
    _touch(tmp_path / "web" / "server.js")
    _touch(tmp_path / "README.md")
    _touch(tmp_path / "node_modules" / "lib" / "x.js")
    _touch(tmp_path / ".venv" / "y.py")
    _touch(tmp_path / "static" / "app.min.js")
    got = [p.as_posix() for p in collect_targets(tmp_path)]
    assert got == ["app.py", "web/server.js"]


def test_ignore_files_and_extra_excludes(tmp_path):
    _touch(tmp_path / "keep.py")
    _touch(tmp_path / "gen" / "a.py")
    _touch(tmp_path / "legacy" / "b.py")
    _touch(tmp_path / "tests" / "c.py")
    (tmp_path / ".gitignore").write_text("gen/\n")
    (tmp_path / ".payscanignore").write_text("legacy/\n")
    got = {p.as_posix() for p in collect_targets(tmp_path, extra_excludes=["tests/"])}
    assert got == {"keep.py"}
    got = {p.as_posix() for p in collect_targets(tmp_path, use_ignore_files=False)}
    assert got == {"keep.py", "gen/a.py", "legacy/b.py", "tests/c.py"}


def test_skips_large_files(tmp_path):
    _touch(tmp_path / "small.py")
    _touch(tmp_path / "big.py", "x" * 2000)
    got = [p.as_posix() for p in collect_targets(tmp_path, max_file_bytes=1000)]
    assert got == ["small.py"]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_skips_symlinks(tmp_path):
    outside = tmp_path / "outside"
    _touch(outside / "secret.py")
    root = tmp_path / "root"
    _touch(root / "app.py")
    (root / "linked_dir").symlink_to(outside, target_is_directory=True)
    (root / "linked.py").symlink_to(outside / "secret.py")
    assert [p.as_posix() for p in collect_targets(root)] == ["app.py"]


def test_single_file(tmp_path):
    _touch(tmp_path / "one.py")
    _touch(tmp_path / "notes.txt")
    assert [p.as_posix() for p in collect_targets(tmp_path / "one.py")] == ["one.py"]
    assert collect_targets(tmp_path / "notes.txt") == []
