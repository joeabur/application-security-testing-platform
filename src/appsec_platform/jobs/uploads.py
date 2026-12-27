"""Safe upload validation and extraction (zip only).

Rejected: non-zip files, archives over the size cap, encrypted entries, symlinks
and other special files, absolute paths, ``..`` traversal segments, backslashes,
drive/stream separators, duplicate entries, too many files and archives whose
declared or actual uncompressed size exceeds the cap (zip bombs).
"""

from __future__ import annotations

import hashlib
import io
import shutil
import stat
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from appsec_platform.core.config import Settings


class UploadError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class StoredUpload:
    upload_id: uuid.UUID
    sha256: str
    size_bytes: int
    original_name: str
    stored_path: str
    file_count: int
    extracted_bytes: int


def sanitize_original_name(name: str | None) -> str:
    raw = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = "".join(ch for ch in raw if 0x20 <= ord(ch) < 0x7F).strip()
    if not cleaned:
        cleaned = "upload.zip"
    return cleaned[:120]


def _safe_entry_path(name: str) -> PurePosixPath:
    if not name or "\x00" in name:
        raise UploadError("invalid_entry_name", "empty or NUL entry name")
    if "\\" in name:
        raise UploadError("backslash_not_allowed", "backslash in entry name")
    if name.startswith("/"):
        raise UploadError("absolute_path_not_allowed", "absolute path in archive")
    if ":" in name:
        raise UploadError("drive_or_stream_not_allowed", "colon in entry name")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise UploadError("invalid_entry_name", "control character in entry name")
    parts = name.rstrip("/").split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise UploadError("path_traversal", "unsafe path segment in archive")
    return PurePosixPath(*parts)


def validate_and_extract_zip(
    data: bytes, *, settings: Settings
) -> tuple[list[tuple[str, bytes]], int]:
    """Validate ``data`` as a zip archive and return ``(files, total_bytes)``.

    Files are returned as ``(relative_posix_path, content)`` and never touch disk.
    """
    if not data:
        raise UploadError("empty_upload", "uploaded file is empty")
    if len(data) > settings.max_upload_bytes:
        raise UploadError("upload_too_large", "upload exceeds the size limit")
    if not zipfile.is_zipfile(io.BytesIO(data)):
        raise UploadError("invalid_zip", "upload is not a zip archive")
    files: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > settings.max_upload_files + 1:
                raise UploadError("too_many_files", "archive contains too many entries")
            for info in infos:
                if info.flag_bits & 0x1:
                    raise UploadError("encrypted_entry", "encrypted archives are not supported")
                path = _safe_entry_path(info.filename)
                mode = (info.external_attr >> 16) & 0xFFFF
                file_type = stat.S_IFMT(mode)
                if file_type == stat.S_IFLNK:
                    raise UploadError("symlink_not_allowed", "archive contains a symlink")
                if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise UploadError("special_file_not_allowed", "archive contains a special file")
                if info.is_dir() or info.filename.endswith("/"):
                    continue
                key = str(path)
                if key in seen:
                    raise UploadError("duplicate_entry", "archive contains duplicate entries")
                seen.add(key)
                if info.file_size < 0 or total + info.file_size > settings.max_extracted_bytes:
                    raise UploadError(
                        "archive_too_large", "uncompressed archive exceeds the size limit"
                    )
                if len(files) >= settings.max_upload_files:
                    raise UploadError("too_many_files", "archive contains too many files")
                chunks: list[bytes] = []
                entry_size = 0
                with archive.open(info) as handle:
                    while True:
                        chunk = handle.read(65_536)
                        if not chunk:
                            break
                        entry_size += len(chunk)
                        total += len(chunk)
                        if total > settings.max_extracted_bytes or entry_size > info.file_size:
                            raise UploadError(
                                "archive_too_large", "uncompressed archive exceeds the size limit"
                            )
                        chunks.append(chunk)
                files.append((key, b"".join(chunks)))
    except UploadError:
        raise
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        NotImplementedError,
        RuntimeError,
        OSError,
    ) as exc:
        raise UploadError("invalid_zip", "archive could not be read") from exc
    if not files:
        raise UploadError("empty_archive", "archive contains no files")
    return files, total


def store_upload(
    data: bytes, original_name: str | None, upload_id: uuid.UUID, settings: Settings
) -> StoredUpload:
    """Validate, write the archive and extract files under data_dir/uploads/<id>/."""
    files, total = validate_and_extract_zip(data, settings=settings)
    base = settings.data_dir / "uploads" / str(upload_id)
    if base.exists():
        shutil.rmtree(base)
    src_dir = base / "src"
    try:
        src_dir.mkdir(parents=True, exist_ok=False)
        for rel_path, content in files:
            destination = src_dir.joinpath(*PurePosixPath(rel_path).parts)
            resolved_root = src_dir.resolve()
            if not destination.resolve().is_relative_to(resolved_root):
                raise UploadError("path_traversal", "extracted path escapes the upload directory")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
    except Exception:
        shutil.rmtree(base, ignore_errors=True)
        raise
    archive_path = base / "archive.zip"
    archive_path.write_bytes(data)
    return StoredUpload(
        upload_id=upload_id,
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        original_name=sanitize_original_name(original_name),
        stored_path=f"uploads/{upload_id}/archive.zip",
        file_count=len(files),
        extracted_bytes=total,
    )


def extracted_source_dir(data_dir: Path, upload_id: uuid.UUID) -> Path:
    return data_dir / "uploads" / str(upload_id) / "src"
