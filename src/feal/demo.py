import secrets

from .cipher import FEAL, xor


def demo() -> None:
    k = bytes.fromhex("0123456789ABCDEF")
    zero = bytes(8)
    cases = [
        (k, 8, "CEEF2C86F2490752"),
        (k * 2, 8, "92BEB65D0E9382FB"),
        (k * 2, 32, "9C9B54973DF685F8"),
    ]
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
        base = FEAL(k * 2, n).block(zero)
        for label, key, msg in [
            ("P", k * 2, bytes(7) + b"\1"),
            ("K", (k * 2)[:-1] + b"\xee", zero),
        ]:
            out = FEAL(key, n).block(msg)
            count = int.from_bytes(xor(base, out), "big").bit_count()
            print(n, label, out.hex().upper(), count, f"{100 * count / 64:.4f}%")
