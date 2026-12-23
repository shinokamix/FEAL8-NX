from pathlib import Path

import pytest

from feal import dm, transform
from feal.files import hash_file, transform_file

KEY = bytes(range(32))
LEGACY = bytes.fromhex(
    "00010203040506070461379ee51f618f932081386c2eae0a5f8493efcec311f902c232eadf7dbbde"
)


def test_compatibility(monkeypatch: pytest.MonkeyPatch) -> None:
    data = bytes(range(16))
    assert transform(LEGACY, KEY, True) == data
    monkeypatch.setattr("feal.files.secrets.token_bytes", lambda n: bytes(range(n)))
    assert transform(data, KEY) == LEGACY


@pytest.mark.parametrize("size", [0, 7, 8, 16, 23, 24, 31, 32, 39])
def test_truncated(size: int) -> None:
    with pytest.raises(ValueError, match="целостности"):
        transform(LEGACY[:size], KEY, True)


@pytest.mark.parametrize("key", [b"", bytes(31), bytes(33), bytes(32)])
def test_wrong_key(key: bytes) -> None:
    with pytest.raises(ValueError):
        transform(LEGACY, key, True)


def test_large_file(tmp_path: Path) -> None:
    source, key, enc, back = (
        tmp_path / name for name in ("source", "key", "enc", "back")
    )
    data = bytes(range(256)) * 257
    source.write_bytes(data)
    key.write_bytes(KEY)
    transform_file(source, enc, key)
    transform_file(enc, back, key, True)
    assert back.read_bytes() == data
    assert hash_file(source) == dm(data)
