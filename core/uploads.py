"""Safe handling of user-supplied files.

* `read_bounded` - size-checked reads for small input files.
* `FileSelection.materialize` - turns an in-memory Streamlit upload into a
  temporary file *only for the duration of one analysis*, then deletes it.

No Streamlit import here, so the logic is unit-testable.
"""
from __future__ import annotations

import re
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Iterator, Sequence

_SAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]")
_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL",
                     *(f"COM{i}" for i in range(1, 10)),
                     *(f"LPT{i}" for i in range(1, 10))}
MAX_NAME_LEN = 80


class UploadError(ValueError):
    """Rejected upload. Messages never echo file names or content."""


def _human(n: int) -> str:
    return f"{n / (1024 * 1024):g} MB"


def read_bounded(path: str | Path, max_bytes: int, label: str) -> bytes:
    """Read a regular file after checking its size; never reads more than
    max_bytes + 1 bytes, even if the file grows after the size check."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"{label} file not found.")
    size = p.stat().st_size
    if size == 0:
        raise ValueError(f"{label} file is empty.")
    if size > max_bytes:
        raise ValueError(f"{label} file is too large "
                         f"(limit {_human(max_bytes)}).")
    with open(p, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} file is too large "
                         f"(limit {_human(max_bytes)}).")
    if not data:
        raise ValueError(f"{label} file is empty.")
    return data


def safe_filename(name: str, allowed_suffixes: Sequence[str] | None = None
                  ) -> str:
    """Return a harmless file name that keeps a (validated) extension.
    Any directory part of `name` is discarded."""
    base = PureWindowsPath(PurePosixPath(str(name or "")).name).name
    suffix = Path(base).suffix.lower()
    if allowed_suffixes is not None and suffix not in {
            "." + s.lower().lstrip(".") for s in allowed_suffixes}:
        raise UploadError("Unsupported file type.")
    suffix = _SAFE_CHARS.sub("", suffix)
    stem = _SAFE_CHARS.sub("_", Path(base).stem).strip("._") or "upload"
    stem = stem[:MAX_NAME_LEN]
    if stem.upper() in _WINDOWS_RESERVED:
        stem = "_" + stem
    return stem + suffix


@contextmanager
def materialize_upload(uploaded, max_bytes: int,
                       allowed_suffixes: Sequence[str] | None = None
                       ) -> Iterator[Path]:
    """Write an uploaded file (object with `.name` and `.getbuffer()`) to a
    temporary directory, yield its path, and always delete the directory.

    The size is validated on the in-memory buffer BEFORE anything is
    written to disk."""
    if uploaded is None:
        raise UploadError("No file was uploaded.")
    buf = uploaded.getbuffer()
    size = buf.nbytes if hasattr(buf, "nbytes") else len(buf)
    if size == 0:
        raise UploadError("Uploaded file is empty.")
    if size > max_bytes:
        raise UploadError(f"Uploaded file is too large "
                          f"(limit {_human(max_bytes)}).")
    name = safe_filename(getattr(uploaded, "name", ""), allowed_suffixes)
    with tempfile.TemporaryDirectory(prefix="sectool_") as tmp:
        path = Path(tmp) / name  # fixed directory; name is sanitised
        with open(path, "wb") as fh:
            fh.write(buf)
        yield path


@dataclass
class FileSelection:
    """Either a bundled sample (used in place, never deleted) or an
    in-memory upload (materialised on demand)."""
    sample_path: Path | None = None
    upload: object | None = None
    max_bytes: int = 0
    allowed_suffixes: Sequence[str] | None = None

    @contextmanager
    def materialize(self) -> Iterator[Path]:
        if self.sample_path is not None:
            yield self.sample_path  # bundled sample: no copy, no cleanup
            return
        with materialize_upload(self.upload, self.max_bytes,
                                self.allowed_suffixes) as path:
            yield path
