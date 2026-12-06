from security import hash_password, verify_password, needs_rehash


def test_hashing():
    password = "MyStrongPassword123!"

    hashed = hash_password(password)

    assert hashed != password
    assert hashed.startswith("$argon2id$")


def test_correct_password():
    password = "MyStrongPassword123!"
    hashed = hash_password(password)

    assert verify_password(hashed, password)


def test_incorrect_password():
    hashed = hash_password("CorrectPassword123!")

    assert not verify_password(hashed, "WrongPassword123!")


def test_unique_salts():
    password = "SamePassword123!"

    hash1 = hash_password(password)
    hash2 = hash_password(password)

    assert hash1 != hash2


def test_rehash():
    hashed = hash_password("Password123!")

    assert not needs_rehash(hashed)


if __name__ == "__main__":
    test_hashing()
    test_correct_password()
    test_incorrect_password()
    test_unique_salts()
    test_rehash()

    print("All tests passed.")
