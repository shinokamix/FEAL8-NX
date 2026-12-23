import random

import pytest

from feal import FEAL

KEY = bytes.fromhex("0123456789abcdef")


@pytest.mark.parametrize(
    ("key", "rounds", "expected"),
    [
        (KEY, 8, "ceef2c86f2490752"),
        (KEY * 2, 8, "92beb65d0e9382fb"),
        (KEY * 2, 32, "9c9b54973df685f8"),
    ],
)
def test_vectors(key: bytes, rounds: int, expected: str) -> None:
    cipher = FEAL(key, rounds)
    assert cipher.block(bytes(8)).hex() == expected
    assert cipher.block(bytes.fromhex(expected), True) == bytes(8)


@pytest.mark.parametrize(("size", "rounds"), [(7, 8), (9, 8), (17, 8), (8, 0), (16, 3)])
def test_parameters(size: int, rounds: int) -> None:
    with pytest.raises(ValueError):
        FEAL(bytes(size), rounds)


def test_block_size() -> None:
    with pytest.raises(ValueError):
        FEAL(KEY).block(b"short")


@pytest.mark.parametrize(("size", "rounds"), [(8, 8), (16, 8), (16, 32)])
def test_round_trips(size: int, rounds: int) -> None:
    rng = random.Random(42)
    for _ in range(100):
        cipher = FEAL(rng.randbytes(size), rounds)
        block = rng.randbytes(8)
        assert cipher.block(cipher.block(block), True) == block
