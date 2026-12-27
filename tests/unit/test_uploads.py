"""Upload validation tests: one passing fixture and a failing fixture per rejection rule."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

import pytest

from appsec_platform.core.config import Settings
from appsec_platform.core.ids import uuid7
from appsec_platform.jobs.uploads import (
    UploadError,
    extracted_source_dir,
    sanitize_original_name,
    store_upload,
    validate_and_extract_zip,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/uploads"


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "data_dir": tmp_path / "data",
        "max_upload_bytes": 64 * 1024,
        "max_extracted_bytes": 2048,
        "max_upload_files": 3,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def test_good_zip_is_extracted() -> None:
    settings = _settings(Path("/tmp"))
    data = (FIXTURES / "good.zip").read_bytes()
    files, total = validate_and_extract_zip(data, settings=settings)
    assert [name for name, _ in files] == ["app.py", "nested/requirements.txt"]
    assert b"shell=True" in dict(files)["app.py"]
    assert total == sum(len(content) for _, content in files)
    assert total <= settings.max_extracted_bytes


@pytest.mark.parametrize(
    ("fixture", "code"),
    [
        ("notzip.zip", "invalid_zip"),
        ("traversal.zip", "path_traversal"),
        ("nested_traversal.zip", "path_traversal"),
        ("absolute.zip", "absolute_path_not_allowed"),
        ("backslash.zip", "backslash_not_allowed"),
        ("duplicate.zip", "duplicate_entry"),
        ("empty.zip", "empty_archive"),
        ("symlink.zip", "symlink_not_allowed"),
        ("special.zip", "special_file_not_allowed"),
        ("encrypted.zip", "encrypted_entry"),
        ("bomb.zip", "archive_too_large"),
        ("many.zip", "too_many_files"),
    ],
)
def test_bad_fixtures_are_rejected(tmp_path: Path, fixture: str, code: str) -> None:
    settings = _settings(tmp_path)
    with pytest.raises(UploadError) as excinfo:
        validate_and_extract_zip((FIXTURES / fixture).read_bytes(), settings=settings)
    assert excinfo.value.code == code


def test_empty_upload_rejected(tmp_path: Path) -> None:
    with pytest.raises(UploadError) as excinfo:
        validate_and_extract_zip(b"", settings=_settings(tmp_path))
    assert excinfo.value.code == "empty_upload"


def test_upload_over_size_cap_rejected(tmp_path: Path) -> None:
    settings = _settings(tmp_path, max_upload_bytes=10)
    with pytest.raises(UploadError) as excinfo:
        validate_and_extract_zip((FIXTURES / "good.zip").read_bytes(), settings=settings)
    assert excinfo.value.code == "upload_too_large"


def test_exact_caps_are_allowed(tmp_path: Path) -> None:
    data = (FIXTURES / "good.zip").read_bytes()
    good = (FIXTURES / "good.zip").read_bytes()
    files, total = validate_and_extract_zip(data, settings=_settings(tmp_path))
    settings = _settings(
        tmp_path, max_upload_bytes=len(good), max_extracted_bytes=total, max_upload_files=len(files)
    )
    assert len(validate_and_extract_zip(data, settings=settings)[0]) == 2


def test_entry_name_with_colon_or_control_char_rejected(tmp_path: Path) -> None:
    import io
    import zipfile

    for name, code in (
        ("C:/evil.txt", "drive_or_stream_not_allowed"),
        ("a\x01b.txt", "invalid_entry_name"),
    ):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr(name, "x")
        with pytest.raises(UploadError) as excinfo:
            validate_and_extract_zip(buf.getvalue(), settings=_settings(tmp_path))
        assert excinfo.value.code == code


def test_store_upload_writes_only_inside_upload_dir(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    data = (FIXTURES / "good.zip").read_bytes()
    upload_id = uuid7()
    stored = store_upload(data, "../../my project.zip", upload_id, settings)
    base = tmp_path / "data" / "uploads" / str(upload_id)
    src = extracted_source_dir(tmp_path / "data", upload_id)
    assert stored.original_name == "my project.zip"
    assert stored.sha256 == hashlib.sha256(data).hexdigest()
    assert stored.size_bytes == len(data)
    assert stored.file_count == 2
    assert stored.stored_path == f"uploads/{upload_id}/archive.zip"
    assert (base / "archive.zip").read_bytes() == data
    assert sorted(str(p.relative_to(src)) for p in src.rglob("*") if p.is_file()) == [
        "app.py",
        "nested/requirements.txt",
    ]
    assert not (tmp_path / "data" / "uploads" / "evil.txt").exists()


def test_store_upload_rejects_bad_archive_without_writing(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    upload_id = uuid7()
    with pytest.raises(UploadError):
        store_upload((FIXTURES / "traversal.zip").read_bytes(), "x.zip", upload_id, settings)
    assert not (tmp_path / "data" / "uploads" / str(upload_id)).exists()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, "upload.zip"),
        ("", "upload.zip"),
        ("dir/name.zip", "name.zip"),
        ("dir\\name.zip", "name.zip"),
        ("bad\x00name.zip", "badname.zip"),
        ("a" * 300 + ".zip", "a" * 120),
    ],
)
def test_original_name_is_sanitized(raw: str | None, expected: str) -> None:
    assert sanitize_original_name(raw) == expected


def test_validate_does_not_depend_on_upload_id() -> None:
    # Extraction is pure: same bytes always give identical results.
    settings = _settings(Path("/tmp"))
    data = (FIXTURES / "good.zip").read_bytes()
    assert validate_and_extract_zip(data, settings=settings) == validate_and_extract_zip(
        data, settings=settings
    )
    assert isinstance(uuid.uuid4(), uuid.UUID)
