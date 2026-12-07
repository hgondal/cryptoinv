from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Iterator

DEFAULT_EXCLUDES = [
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox",
    ".mypy_cache", ".pytest_cache", "dist", "build", "target", ".idea", ".gradle",
]


def iter_files(roots: list[str], excludes: list[str] | None = None,
               max_bytes: int = 5 * 1024 * 1024) -> Iterator[Path]:
    excludes = DEFAULT_EXCLUDES + list(excludes or [])
    for root in roots:
        root_p = Path(root)
        if root_p.is_file():
            yield root_p
            continue
        for dirpath, dirnames, filenames in os.walk(root_p, followlinks=False):
            dirnames[:] = [d for d in dirnames
                           if not any(fnmatch.fnmatch(d, pat) for pat in excludes)]
            for fn in filenames:
                if any(fnmatch.fnmatch(fn, pat) for pat in excludes):
                    continue
                p = Path(dirpath) / fn
                try:
                    if p.is_symlink() or not p.is_file() or p.stat().st_size > max_bytes:
                        continue
                except OSError:
                    continue
                yield p


def is_probably_text(data: bytes) -> bool:
    return b"\x00" not in data[:8192]
