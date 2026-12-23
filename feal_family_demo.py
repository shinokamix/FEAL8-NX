"""Учебный FEAL. Для конфиденциальных данных не применять."""
import argparse
import secrets
from pathlib import Path
from struct import pack, unpack


def s(x, y, delta=0):
    t = (x + y + delta) & 255
    return ((t << 2) | (t >> 6)) & 255


def f(x, k):
    a, b, c, d = pack(">I", x)
    u = a ^ b ^ (k >> 8)
    v = c ^ d ^ (k & 255)
    b = s(u, v, 1)
    c = s(v, b)
    return (s(a, b) << 24) | (b << 16) | (c << 8) | s(d, c, 1)


def fk(x, y):
    a, b, c, d, p, q, r, t = pack(">II", x, y)
    v = c ^ d
    b = s(a ^ b, v ^ p, 1)
    c = s(v, b ^ q)
    return (s(a, b ^ r) << 24) | (b << 16) | (c << 8) | s(d, c ^ t, 1)


class FEAL:
    def __init__(self, key, rounds=32):
        if len(key) not in (8, 16) or rounds < 2 or rounds % 2:
            raise ValueError("Нужен ключ 8 или 16 байт и чётное число раундов >= 2")
        a, b, x, y = unpack(">4I", key.ljust(16, b'\0'))
        q = (x ^ y, x, y)
        d = 0
        words = []
        for i in range(rounds // 2 + 4):
            d, a, b = a, b, fk(a, b ^ d ^ q[i % 3])
            words.append(b)
        self.k = [v for w in words[:-4] for v in (w >> 16, w & 65535)]
        self.pre = words[-4:-2]
        self.post = words[-2:]

    def block(self, data, reverse=False):
        first, last = (self.post, self.pre) if reverse else (self.pre, self.post)
        left, right = unpack(">II", data)
        left ^= first[0]
        right ^= first[1] ^ left
        for k in (reversed(self.k) if reverse else self.k):
            left, right = right, left ^ f(right, k)
        return pack(">II", right ^ last[0], left ^ right ^ last[1])


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def dm(data):
    h = bytes(8)
    padded = data + b'\x80' + bytes((7 - len(data)) % 16) + pack(">Q", len(data)*8)
    for i in range(0, len(padded), 16):
        h = xor(FEAL(padded[i:i+16]).block(h), h)
    return h


def mac(key, data):
    return dm(xor(key, b'\x5c'*16) + dm(xor(key, b'\x36'*16) + data))


def transform(data, key, decrypt=False):
    if len(key) != 32:
        raise ValueError("Файл ключа должен содержать 32 байта")
    cipher = FEAL(key[:16])
    auth = key[16:]
    if decrypt:
        if (len(data) < 24 or len(data) % 8 or
                not secrets.compare_digest(mac(auth, data[:-8]), data[-8:])):
            raise ValueError("Ошибка целостности: неверный ключ или файл изменён")
        prev, data = data[:8], data[8:-8]
        result = bytearray()
    else:
        prev = secrets.token_bytes(8)
        result = bytearray(prev)
        n = 8 - len(data) % 8
        data += bytes([n])*n
    for i in range(0, len(data), 8):
        chunk = data[i:i+8]
        if decrypt:
            result.extend(xor(cipher.block(chunk, True), prev))
            prev = chunk
        else:
            prev = cipher.block(xor(chunk, prev))
            result.extend(prev)
    if decrypt:
        n = result[-1]
        if not 1 <= n <= 8 or result[-n:] != bytes([n])*n:
            raise ValueError("Ошибка дополнения")
        return bytes(result[:-n])
    return bytes(result) + mac(auth, bytes(result))


def demo():
    k = bytes.fromhex("0123456789ABCDEF")
    zero = bytes(8)
    cases = [(k, 8, "CEEF2C86F2490752"), (k*2, 8, "92BEB65D0E9382FB"),
             (k*2, 32, "9C9B54973DF685F8")]
    for key, n, expected in cases:
        c = FEAL(key, n)
        out = c.block(zero)
        print(n, key.hex().upper(), out.hex().upper())
        if out.hex().upper() != expected or c.block(out, True) != zero:
            raise RuntimeError("Ошибка вектора")
        for _ in range(100):
            c = FEAL(secrets.token_bytes(len(key)), n)
            p = secrets.token_bytes(8)
            if c.block(c.block(p), True) != p:
                raise RuntimeError("Ошибка обратимости")
    print("3/3 vectors, 300/300 round trips")
    for n in (8, 32):
        base = FEAL(k*2, n).block(zero)
        for label, key, msg in [('P', k*2, bytes(7)+b'\1'),
                                ('K', (k*2)[:-1]+b'\xee', zero)]:
            out = FEAL(key, n).block(msg)
            count = int.from_bytes(xor(base, out), 'big').bit_count()
            print(n, label, out.hex().upper(), count, f"{100*count/64:.4f}%")


def save(path, data):
    with path.open('xb') as stream:
        stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd')
    sub.add_parser('demo')
    sub.add_parser('keygen').add_argument('key', type=Path)
    sub.add_parser('hash').add_argument('source', type=Path)
    for cmd in ('enc', 'dec'):
        p = sub.add_parser(cmd)
        for field in ('key', 'source', 'target'):
            p.add_argument(field, type=Path)
    a = parser.parse_args()
    try:
        if a.cmd == 'keygen':
            save(a.key, secrets.token_bytes(32))
        elif a.cmd == 'hash':
            print(dm(a.source.read_bytes()).hex())
        elif a.cmd in ('enc', 'dec'):
            save(a.target, transform(a.source.read_bytes(), a.key.read_bytes(), a.cmd == 'dec'))
        else:
            demo()
            return
        if a.cmd != 'hash':
            print("OK")
    except (ValueError, OSError) as exc:
        parser.exit(1, str(exc)+'\n')


if __name__ == '__main__':
    main()
