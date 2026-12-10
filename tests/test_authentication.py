
from backend.app.authentication import hash_password, verify_password


def test_password_hash_is_not_plain_text():
    password = "ContinuityProof-Test-2026!"

    stored_hash = hash_password(password)

    assert stored_hash != password
    assert password not in stored_hash


def test_correct_password_is_verified():
    password = "ContinuityProof-Test-2026!"

    stored_hash = hash_password(password)

    assert verify_password(password, stored_hash) is True


def test_incorrect_password_is_rejected():
    stored_hash = hash_password("Correct-Password-2026!")

    assert verify_password("Wrong-Password-2026!", stored_hash) is False


def test_password_hash_uses_unique_salts():
    password = "ContinuityProof-Test-2026!"

    first_hash = hash_password(password)
    second_hash = hash_password(password)

    assert first_hash != second_hash
    assert verify_password(password, first_hash) is True
    assert verify_password(password, second_hash) is True


def test_empty_password_is_rejected():
    import pytest

    with pytest.raises(ValueError):
        hash_password("")


def test_malformed_password_hash_is_rejected():
    assert verify_password("SomePassword123!", "invalid-hash") is False
