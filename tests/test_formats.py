"""Проверка TXT, BMP и ZIP с замерами времени."""

import secrets
import struct
import time
import zipfile
from pathlib import Path

from feal import dm, transform


def test_formats(tmp_path: Path) -> None:
    key = secrets.token_bytes(32)
    (tmp_path / "text.txt").write_bytes(("Даяна и Наиль, 09-311.\n" * 60).encode())
    pixels = bytes(range(192))
    header = struct.pack(
        "<2sIHHIIiiHHIIiiII", b"BM", 246, 0, 0, 54, 40, 8, 8, 1, 24, 0, 192, 0, 0, 0, 0
    )
    (tmp_path / "image.bmp").write_bytes(header + pixels)
    with zipfile.ZipFile(tmp_path / "data.zip", "w") as archive:
        for name in ("text.txt", "image.bmp"):
            archive.writestr(zipfile.ZipInfo(name), (tmp_path / name).read_bytes())
    for name in ("text.txt", "image.bmp", "data.zip"):
        data = (tmp_path / name).read_bytes()
        start = time.perf_counter()
        enc = transform(data, key)
        mid = time.perf_counter()
        dec = transform(enc, key, True)
        end = time.perf_counter()
        assert dec == data, name
        print(
            name,
            len(data),
            len(enc),
            dm(data).hex(),
            dm(dec).hex(),
            round((mid - start) * 1000, 1),
            round((end - mid) * 1000, 1),
        )
