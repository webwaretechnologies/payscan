"""Pick which files to scan."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

import pathspec

SUPPORTED_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}

# Dependency, build and tool folders. Matched with .gitignore syntax.
DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git/",
    ".hg/",
    ".svn/",
    "node_modules/",
    "bower_components/",
    "vendor/",
    "venv/",
    ".venv/",
    "site-packages/",
    "__pycache__/",
    ".tox/",
    ".nox/",
    ".mypy_cache/",
    ".pytest_cache/",
    ".ruff_cache/",
    "dist/",
    "build/",
    ".next/",
    ".nuxt/",
    "coverage/",
    "*.min.js",
    "*.bundle.js",
)

IGNORE_FILES: tuple[str, ...] = (".gitignore", ".payscanignore")

MAX_FILE_BYTES = 1_000_000


def _read_ignore_lines(root: Path) -> list[str]:
    lines: list[str] = []
    for name in IGNORE_FILES:
        path = root / name
        if path.is_file():
            lines.extend(path.read_text(encoding="utf-8", errors="replace").splitlines())
    return lines


def build_spec(
    root: Path, extra_excludes: Iterable[str] = (), use_ignore_files: bool = True
) -> pathspec.GitIgnoreSpec:
    lines = list(DEFAULT_EXCLUDES)
    if use_ignore_files:
        lines.extend(_read_ignore_lines(root))
    lines.extend(extra_excludes)
    return pathspec.GitIgnoreSpec.from_lines(lines)


def collect_targets(
    root: Path,
    extra_excludes: Iterable[str] = (),
    use_ignore_files: bool = True,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> list[Path]:
    """Return supported source files under `root`, as paths relative to `root`.

    If `root` is a single file, it's returned on its own (if supported).
    Symlinks are skipped so a scan can't wander outside the root.
    """
    root = root.resolve()
    if root.is_file():
        return [Path(root.name)] if root.suffix.lower() in SUPPORTED_EXTENSIONS else []

    spec = build_spec(root, extra_excludes, use_ignore_files)
    targets: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        rel_dir = current.relative_to(root).as_posix()
        prefix = "" if rel_dir == "." else f"{rel_dir}/"

        keep = []
        for d in sorted(dirnames):
            if (current / d).is_symlink() or spec.match_file(f"{prefix}{d}/"):
                continue
            keep.append(d)
        dirnames[:] = keep

        for name in sorted(filenames):
            full = current / name
            rel = f"{prefix}{name}"
            if full.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            if full.is_symlink() or spec.match_file(rel):
                continue
            try:
                if full.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            targets.append(Path(rel))
    return targets
