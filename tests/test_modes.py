from io import BytesIO

import pytest

from feal import FEAL
from feal.modes import decrypt, encrypt


@pytest.mark.parametrize("n", [0, 1, 7, 8, 9, 15, 16, 17])
def test_boundaries(n: int) -> None:
    data = bytes(range(n))
    cipher = FEAL(bytes(16))
    iv = bytes(range(8))
    body = b"".join(encrypt(BytesIO(data), cipher, iv))
    assert len(body) == (n // 8 + 1) * 8
    assert b"".join(decrypt(BytesIO(body), cipher, iv)) == data


def test_invalid_padding() -> None:
    cipher = FEAL(bytes(16))
    with pytest.raises(ValueError, match="дополнения"):
        list(decrypt(BytesIO(cipher.block(bytes(8))), cipher, bytes(8)))
