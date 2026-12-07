"""Safe file output: temp file in the target directory, fsync, then an atomic rename.

* The target is never truncated before the new content is complete, so a failure leaves
  the old file (or nothing) in place, never a partial one.
* A symlink at the target is replaced, never followed.
* New files get `mode` from the start (mkstemp creates them 0600).
* overwrite=False refuses an existing path, including a dangling symlink.
* atomic_write_pair commits two files (a key and its .pub) together: if the second
  cannot be written, the first is rolled back.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path
from typing import BinaryIO, Iterator

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _fsync_dir(d: Path) -> None:
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:
        return  # not supported on this platform
    try:
        os.fsync(fd)
    except OSError:
        pass  # some filesystems cannot fsync a directory; the file itself was fsynced
    finally:
        os.close(fd)


def _chmod(fd: int, path: str, mode: int) -> None:
    # Callers pass 0o644 only for public data (.pub files, ciphertext, manifests);
    # secrets keep mkstemp's 0o600.
    if hasattr(os, "fchmod"):
        os.fchmod(fd, mode)
    else:  # Windows before Python 3.13
        os.chmod(path, mode)


def _temp(path: Path, data: bytes, mode: int) -> str:
    """Write data to a fsynced temp file next to path; return its name."""
    d = path.parent if str(path.parent) else Path(".")
    fd, tmp = tempfile.mkstemp(prefix=".pqc-", dir=d)
    try:
        if mode != 0o600:
            _chmod(fd, tmp, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    return tmp


def _commit_new(tmp: str, path: Path) -> None:
    """Move tmp to path, failing if path exists (even as a dangling symlink)."""
    try:
        os.link(tmp, path)  # atomic and exclusive
    except FileExistsError:
        raise FileExistsError(f"{path} already exists") from None
    except OSError:
        # No hard links on this filesystem: create the name exclusively and write the
        # content into it directly, so it is never visible empty for long or left empty.
        data = Path(tmp).read_bytes()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
        try:
            mode = os.stat(tmp).st_mode & 0o777
            if mode != 0o600:
                _chmod(fd, str(path), mode)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
            raise
    os.unlink(tmp)


def _commit(tmp: str, path: Path, overwrite: bool) -> None:
    if overwrite:
        os.replace(tmp, path)
    else:
        _commit_new(tmp, path)


@contextlib.contextmanager
def atomic_output(path: str | os.PathLike, *, mode: int = 0o600,
                  overwrite: bool = False) -> Iterator[BinaryIO]:
    """Yield a binary file; on normal exit it atomically becomes `path`."""
    p = Path(path)
    if not overwrite and os.path.lexists(p):
        raise FileExistsError(f"{p} already exists")
    d = p.parent if str(p.parent) else Path(".")
    fd, tmp = tempfile.mkstemp(prefix=".pqc-", dir=d)
    try:
        if mode != 0o600:
            _chmod(fd, tmp, mode)
        with os.fdopen(fd, "wb") as f:
            yield f
            f.flush()
            os.fsync(f.fileno())
        _commit(tmp, p, overwrite)
        _fsync_dir(d)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def atomic_write(path: str | os.PathLike, data: bytes, *, mode: int = 0o600,
                 overwrite: bool = False) -> None:
    with atomic_output(path, mode=mode, overwrite=overwrite) as f:
        f.write(data)


def atomic_write_pair(first: tuple[Path, bytes, int], second: tuple[Path, bytes, int], *,
                      overwrite: bool = False) -> None:
    """Write two files as a unit: both temp files are complete before either is committed,
    and if the second commit fails the first is rolled back (old content restored)."""
    (p1, d1, m1), (p2, d2, m2) = first, second
    if not overwrite:
        for q in (p1, p2):
            if os.path.lexists(q):
                raise FileExistsError(f"{q} already exists")
    t1 = _temp(p1, d1, m1)
    try:
        t2 = _temp(p2, d2, m2)
    except BaseException:
        os.unlink(t1)
        raise
    backup = None
    try:
        if overwrite and os.path.lexists(p1) and not os.path.islink(p1):
            backup = _temp(p1, Path(p1).read_bytes(), os.stat(p1).st_mode & 0o777)
        _commit(t1, p1, overwrite)
        try:
            _commit(t2, p2, overwrite)
        except BaseException:
            if backup is not None:
                os.replace(backup, p1)  # put the old first file back
                backup = None
            else:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(p1)
            raise
    finally:
        for t in (t1, t2, backup):
            if t is not None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(t)
    _fsync_dir(p1.parent if str(p1.parent) else Path("."))
