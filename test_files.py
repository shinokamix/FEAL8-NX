"""Запуск: python test_files.py"""
from feal_family_demo import transform, dm
import secrets, tempfile, time, zipfile, struct, subprocess, sys
from pathlib import Path


def run(folder):
    key = secrets.token_bytes(32)
    (folder/'key.bin').write_bytes(key)
    (folder/'text.txt').write_bytes(('Даяна и Наиль, 09-311.\n'*60).encode())
    pixels = bytes(range(192))
    header = struct.pack('<2sIHHIIiiHHIIiiII', b'BM', 246, 0, 0, 54, 40, 8, 8, 1, 24, 0, 192, 0, 0, 0, 0)
    (folder/'image.bmp').write_bytes(header + pixels)
    with zipfile.ZipFile(folder/'data.zip', 'w') as archive:
        for name in ('text.txt', 'image.bmp'):
            archive.writestr(zipfile.ZipInfo(name), (folder/name).read_bytes())
    for name in ('text.txt', 'image.bmp', 'data.zip'):
        data = (folder/name).read_bytes()
        start = time.perf_counter()
        enc = transform(data, key)
        mid = time.perf_counter()
        dec = transform(enc, key, True)
        end = time.perf_counter()
        (folder/'restored').write_bytes(dec)
        back = (folder/'restored').read_bytes()
        print(name, len(data), len(enc), dm(data).hex(), dm(back).hex(),
              round((mid-start)*1000,1), round((end-mid)*1000,1), flush=True)
        if back != data:
            raise RuntimeError(name)
    for n in (0,1,7,8,9,15,16,17):
        data = secrets.token_bytes(n)
        if transform(transform(data,key),key,True) != data:
            raise RuntimeError(n)
    print("8/8 boundary lengths", flush=True)
    for pos in (0,8,-1):
        changed = bytearray(enc)
        changed[pos] ^= 1
        (folder/'bad.bin').write_bytes(changed)
        print(f"offset {pos}: XOR 01", flush=True)
        cmd = [sys.executable, str(Path(__file__).resolve().with_name('feal_family_demo.py')),
               'dec','key.bin','bad.bin','out.bin']
        p = subprocess.run(cmd, cwd=folder, capture_output=True, text=True)
        print(p.stderr.strip(), flush=True)
        if p.returncode != 1 or 'целостности' not in p.stderr or (folder/'out.bin').exists():
            raise RuntimeError("Integrity check failed")
        print("exit 1 | out.bin absent", flush=True)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
