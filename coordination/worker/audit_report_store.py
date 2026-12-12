"""Private, explicit and bounded storage for redacted TAB audit reports."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Any

REPORT_SCHEMA = "TAB-repository-audit-v1"
REPORT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_REPORTS = 1000
MAX_TOTAL_REPORT_BYTES = 64 * 1024 * 1024
STORE_PARTS = (".termoose", "audits")


class ReportStoreError(RuntimeError):
    """A report-store invariant could not be established."""


def _home_path() -> Path:
    supplied = Path.home()
    if not supplied.is_absolute():
        raise ReportStoreError("home directory is not absolute")
    try:
        home = supplied.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ReportStoreError("home directory is unavailable") from exc
    current = Path(home.anchor)
    for part in home.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except OSError as exc:
            raise ReportStoreError("canonical home directory path is unavailable") from exc
        if stat.S_ISLNK(info.st_mode):
            raise ReportStoreError("canonical home directory path contains a symbolic link")
    try:
        info = home.stat()
    except OSError as exc:
        raise ReportStoreError("home directory is unavailable") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise ReportStoreError("home directory ownership or type is unsafe")
    return home


def store_directory_path() -> Path:
    return _home_path().joinpath(*STORE_PARTS)


def _open_store_dir(*, create: bool) -> int:
    home = _home_path()
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(home, flags)
    except OSError as exc:
        raise ReportStoreError("home directory could not be opened safely") from exc
    try:
        home_info = os.fstat(fd)
        if not stat.S_ISDIR(home_info.st_mode) or home_info.st_uid != os.getuid():
            raise ReportStoreError("home directory changed or has unsafe ownership")
        for part in STORE_PARTS:
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise ReportStoreError("private report directory could not be created") from exc
            try:
                child_fd = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError as exc:
                message = ("private report directory does not exist" if not create
                           else "private report directory is unavailable")
                raise ReportStoreError(message) from exc
            except OSError as exc:
                raise ReportStoreError("private report directory is unavailable or unsafe") from exc
            child_info = os.fstat(child_fd)
            if (not stat.S_ISDIR(child_info.st_mode) or child_info.st_uid != os.getuid()
                    or stat.S_IMODE(child_info.st_mode) != 0o700):
                os.close(child_fd)
                raise ReportStoreError("private report directory must be user-owned mode 0700")
            os.close(fd)
            fd = child_fd
        return fd
    except Exception:
        os.close(fd)
        raise


def _validate_report(report: Any) -> tuple[str, bytes]:
    if not isinstance(report, dict) or report.get("schema") != REPORT_SCHEMA:
        raise ReportStoreError("unsupported audit report schema")
    report_id = report.get("report_id")
    if not isinstance(report_id, str) or REPORT_ID_RE.fullmatch(report_id) is None:
        raise ReportStoreError("audit report identifier is invalid")
    try:
        payload = (json.dumps(report, ensure_ascii=True, sort_keys=True,
                              separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ReportStoreError("audit report is not valid JSON data") from exc
    if len(payload) > MAX_REPORT_BYTES:
        raise ReportStoreError("audit report exceeds the storage size limit")
    return report_id, payload


def _ensure_disjoint(repository: str | os.PathLike[str] | None) -> None:
    if repository is None:
        return
    try:
        root = Path(repository).expanduser().resolve(strict=True)
        store = store_directory_path().resolve(strict=False)
        common = Path(os.path.commonpath((str(root), str(store))))
    except (OSError, RuntimeError, ValueError) as exc:
        raise ReportStoreError("repository and report storage paths could not be compared") from exc
    if common == root or common == store:
        raise ReportStoreError("private report storage must be outside the audited checkout")


def save_report(report: dict[str, Any], *, repository: str | os.PathLike[str] | None = None) -> Path:
    # Atomic no-overwrite publication requires hard-link support; never fall back to an overwriting rename.
    if not callable(getattr(os, "link", None)):
        raise ReportStoreError("atomic hard-link publication is unavailable on this platform")
    report_id, payload = _validate_report(report)
    _ensure_disjoint(repository)
    directory_fd = _open_store_dir(create=True)
    try:
        with os.scandir(directory_fd) as entries:
            existing_names = sorted(entry.name for entry in entries)
        if len(existing_names) >= MAX_REPORTS:
            raise ReportStoreError("report count exceeds the storage limit")
        existing_bytes = 0
        for existing_name in existing_names:
            match = re.fullmatch(r"([0-9a-f]{32})\.json", existing_name)
            if match is None:
                raise ReportStoreError("unexpected entry in private report directory")
            info = os.stat(existing_name, dir_fd=directory_fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or info.st_size > MAX_REPORT_BYTES):
                raise ReportStoreError("unsafe or oversized existing report")
            existing_bytes += info.st_size
            if existing_bytes > MAX_TOTAL_REPORT_BYTES:
                raise ReportStoreError("stored report bytes exceed the storage limit")
            _read_report_at(directory_fd, match.group(1))
        if existing_bytes + len(payload) > MAX_TOTAL_REPORT_BYTES:
            raise ReportStoreError("report store would exceed its total byte limit")
    except Exception:
        os.close(directory_fd)
        raise
    temporary = f".{report_id}.{secrets.token_hex(12)}.tmp"
    final_name = f"{report_id}.json"
    fd = -1
    temporary_created = False
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(temporary, flags, 0o600, dir_fd=directory_fd)
        temporary_created = True
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise ReportStoreError("report write did not make progress")
            view = view[written:]
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size != len(payload)):
            raise ReportStoreError("temporary report failed its integrity checks")
        os.close(fd)
        fd = -1
        # A hard link publishes the fully written file atomically and never overwrites.
        os.link(temporary, final_name, src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd, follow_symlinks=False)
        os.unlink(temporary, dir_fd=directory_fd)
        temporary_created = False
        os.fsync(directory_fd)
        return store_directory_path() / final_name
    except FileExistsError as exc:
        raise ReportStoreError("a report with this identifier already exists") from exc
    except OSError as exc:
        raise ReportStoreError("private report could not be stored atomically") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if temporary_created:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            except OSError:
                pass
        os.close(directory_fd)


def _strict_json(payload: bytes, report_id: str) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    try:
        report = json.loads(payload.decode("utf-8", "strict"), object_pairs_hook=pairs,
                            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("invalid constant")))
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise ReportStoreError("stored report is not strict UTF-8 JSON") from exc
    if (not isinstance(report, dict) or report.get("schema") != REPORT_SCHEMA
            or report.get("report_id") != report_id):
        raise ReportStoreError("stored report schema or identifier does not match its filename")
    return report


def _read_report_at(directory_fd: int, report_id: str) -> dict[str, Any]:
    if not isinstance(report_id, str) or REPORT_ID_RE.fullmatch(report_id) is None:
        raise ReportStoreError("report identifier is invalid")
    name = f"{report_id}.json"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(name, flags, dir_fd=directory_fd)
    except OSError as exc:
        raise ReportStoreError("report is unavailable or is not a regular file") from exc
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                or before.st_size > MAX_REPORT_BYTES):
            raise ReportStoreError("stored report has unsafe type, permissions or size")
        chunks = bytearray()
        while len(chunks) <= MAX_REPORT_BYTES:
            part = os.read(fd, min(65536, MAX_REPORT_BYTES + 1 - len(chunks)))
            if not part:
                break
            chunks.extend(part)
        after = os.fstat(fd)
        if (len(chunks) != before.st_size or len(chunks) > MAX_REPORT_BYTES
                or after.st_ino != before.st_ino or after.st_dev != before.st_dev
                or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns
                or after.st_ctime_ns != before.st_ctime_ns):
            raise ReportStoreError("stored report changed during bounded read")
        return _strict_json(bytes(chunks), report_id)
    finally:
        os.close(fd)


def _open_existing_store() -> int:
    return _open_store_dir(create=False)


def list_reports() -> list[dict[str, Any]]:
    try:
        directory_fd = _open_existing_store()
    except ReportStoreError as exc:
        if str(exc) == "private report directory does not exist":
            return []
        raise
    try:
        with os.scandir(directory_fd) as entries:
            names = sorted(entry.name for entry in entries)
        if len(names) > MAX_REPORTS:
            raise ReportStoreError("report count exceeds the listing limit")
        reports = []
        total_bytes = 0
        for name in names:
            match = re.fullmatch(r"([0-9a-f]{32})\.json", name)
            if match is None:
                raise ReportStoreError("unexpected entry in private report directory")
            info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or info.st_size > MAX_REPORT_BYTES):
                raise ReportStoreError("unsafe or oversized report blocks listing")
            total_bytes += info.st_size
            if total_bytes > MAX_TOTAL_REPORT_BYTES:
                raise ReportStoreError("report listing exceeds the total byte limit")
            report = _read_report_at(directory_fd, match.group(1))
            repository = report.get("repository", {})
            reports.append({
                "report_id": match.group(1),
                "generated_at": report.get("generated_at"),
                "repository": repository.get("root") if isinstance(repository, dict) else None,
                "head": repository.get("head") if isinstance(repository, dict) else None,
                "status": report.get("status"),
            })
        return reports
    finally:
        os.close(directory_fd)


def load_report(report_id: str) -> dict[str, Any]:
    directory_fd = _open_existing_store()
    try:
        return _read_report_at(directory_fd, report_id)
    finally:
        os.close(directory_fd)


def delete_report(report_id: str) -> None:
    if not isinstance(report_id, str) or REPORT_ID_RE.fullmatch(report_id) is None:
        raise ReportStoreError("report identifier is invalid")
    directory_fd = _open_existing_store()
    name = f"{report_id}.json"
    try:
        before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        _read_report_at(directory_fd, report_id)
        after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (not stat.S_ISREG(after.st_mode) or after.st_ino != before.st_ino
                or after.st_dev != before.st_dev or after.st_size != before.st_size
                or after.st_mtime_ns != before.st_mtime_ns
                or after.st_ctime_ns != before.st_ctime_ns or after.st_uid != os.getuid()
                or stat.S_IMODE(after.st_mode) != 0o600 or after.st_nlink != 1):
            raise ReportStoreError("report changed during explicit deletion")
        os.unlink(name, dir_fd=directory_fd)
        os.fsync(directory_fd)
    except OSError as exc:
        raise ReportStoreError("report could not be deleted safely") from exc
    finally:
        os.close(directory_fd)


def prune_reports(*, retention_days: int, now: float | None = None) -> list[str]:
    if type(retention_days) is not int or not 1 <= retention_days <= 3650:
        raise ReportStoreError("retention days must be an integer from 1 to 3650")
    directory_fd = _open_existing_store()
    cutoff = (time.time() if now is None else now) - retention_days * 86400
    removed: list[str] = []
    try:
        with os.scandir(directory_fd) as entries:
            names = sorted(entry.name for entry in entries)
        if len(names) > MAX_REPORTS:
            raise ReportStoreError("report count exceeds the cleanup limit")
        expired: list[tuple[str, str, int, int, int, int, int]] = []
        total_bytes = 0
        for name in names:
            match = re.fullmatch(r"([0-9a-f]{32})\.json", name)
            if match is None:
                raise ReportStoreError("unexpected entry in private report directory")
            info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or info.st_size > MAX_REPORT_BYTES):
                raise ReportStoreError("unsafe or oversized report blocks retention cleanup")
            total_bytes += info.st_size
            if total_bytes > MAX_TOTAL_REPORT_BYTES:
                raise ReportStoreError("report cleanup exceeds the total byte limit")
            if info.st_mtime <= cutoff:
                _read_report_at(directory_fd, match.group(1))
                expired.append((name, match.group(1), info.st_ino, info.st_dev, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
        # Validate every candidate before deleting any report, avoiding partial cleanup on bad input.
        for name, report_id, inode, device, size, mtime_ns, ctime_ns in expired:
            current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if (not stat.S_ISREG(current.st_mode) or current.st_ino != inode
                    or current.st_dev != device or current.st_size != size
                    or current.st_mtime_ns != mtime_ns or current.st_ctime_ns != ctime_ns
                    or current.st_uid != os.getuid() or stat.S_IMODE(current.st_mode) != 0o600
                    or current.st_nlink != 1):
                raise ReportStoreError("report changed during retention cleanup")
            os.unlink(name, dir_fd=directory_fd)
            removed.append(report_id)
        if removed:
            os.fsync(directory_fd)
        return removed
    except OSError as exc:
        raise ReportStoreError("retention cleanup failed safely") from exc
    finally:
        os.close(directory_fd)
