import subprocess
import sys
from pathlib import Path

import pytest


def cli(folder: Path, *args: str, code: int = 0) -> str:
    p = subprocess.run(
        [sys.executable, "-m", "feal", *args],
        cwd=folder,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p.returncode == code, p.stderr
    return p.stderr if code else p.stdout


@pytest.mark.parametrize("pos", [0, 8, -1])
def test_cli(tmp_path: Path, pos: int) -> None:
    source = tmp_path / "текст 1"
    source.write_bytes(b"abc")
    cli(tmp_path, "keygen", "key")
    key = (tmp_path / "key").read_bytes()
    assert len(key) == 32
    cli(tmp_path, "keygen", "key", code=1)
    assert (tmp_path / "key").read_bytes() == key
    cli(tmp_path, "enc", "key", source.name, "enc")
    cli(tmp_path, "dec", "key", "enc", "back")
    assert (tmp_path / "back").read_bytes() == b"abc"
    assert cli(tmp_path, "hash", "back").strip() == "f75a36d215f4ebba"
    enc = tmp_path / "enc"
    data = bytearray(enc.read_bytes())
    data[pos] ^= 1
    enc.write_bytes(data)
    assert "целостности" in cli(tmp_path, "dec", "key", "enc", "out", code=1)
    assert not (tmp_path / "out").exists()


def test_errors(tmp_path: Path) -> None:
    cli(tmp_path, "enc", code=2)
    cli(tmp_path, "hash", "missing", code=1)
