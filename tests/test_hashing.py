import pytest

from feal.hashing import DaviesMeyer, dm, mac


# Результаты исходной версии ab4b211.
@pytest.mark.parametrize(
    ("data", "digest", "tag"),
    [
        (b"", "55344aeb556d194d", "ce5120f088555a46"),
        (b"abc", "f75a36d215f4ebba", "dca7320e19ff7040"),
        (bytes(range(16)), "d2e5a46702d4eadc", "9bdc14c9353c90d4"),
    ],
)
def test_legacy(data: bytes, digest: str, tag: str) -> None:
    assert dm(data).hex() == digest
    assert mac(bytes(range(16)), data).hex() == tag


@pytest.mark.parametrize("size", [1, 7, 8, 15, 16, 17, 64])
def test_chunks(size: int) -> None:
    data = bytes(range(100))
    h = DaviesMeyer()
    for pos in range(0, len(data), size):
        h.update(data[pos : pos + size])
        assert h.digest() == dm(data[: pos + size])
    assert h.digest() == dm(data)


def test_standard_library_hmac() -> None:
    """Сверить построение HMAC с реализацией стандартной библиотеки."""
    import hmac

    class Digest(DaviesMeyer):
        block_size = 16
        digest_size = 8

    key = bytes(range(16))
    data = bytes(range(100))
    assert mac(key, data) == hmac.digest(key, data, Digest)  # type: ignore[arg-type]  # hmac.digest uses only update and digest
