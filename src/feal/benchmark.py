"""Запуск: python test_files.py"""

import secrets
import struct
import tempfile
import time
import zipfile
from pathlib import Path

from . import dm, transform


def run(folder: Path) -> None:
    key = secrets.token_bytes(32)
    (folder / "text.txt").write_bytes(("Даяна и Наиль, 09-311.\n" * 60).encode())
    pixels = bytes(range(192))
    header = struct.pack(
        "<2sIHHIIiiHHIIiiII", b"BM", 246, 0, 0, 54, 40, 8, 8, 1, 24, 0, 192, 0, 0, 0, 0
    )
    (folder / "image.bmp").write_bytes(header + pixels)
    with zipfile.ZipFile(folder / "data.zip", "w") as archive:
        for name in ("text.txt", "image.bmp"):
            archive.writestr(zipfile.ZipInfo(name), (folder / name).read_bytes())
    for name in ("text.txt", "image.bmp", "data.zip"):
        data = (folder / name).read_bytes()
        start = time.perf_counter()
        enc = transform(data, key)
        mid = time.perf_counter()
        dec = transform(enc, key, True)
        end = time.perf_counter()
        (folder / "restored").write_bytes(dec)
        back = (folder / "restored").read_bytes()
        print(
            name,
            len(data),
            len(enc),
            dm(data).hex(),
            dm(back).hex(),
            round((mid - start) * 1000, 1),
            round((end - mid) * 1000, 1),
            flush=True,
        )
        if back != data:
            raise RuntimeError(name)


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
