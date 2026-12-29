import pytest

from certsys import keys


@pytest.fixture(scope="session")
def registrar_private():
    return keys.generate_private_key()


@pytest.fixture(scope="session")
def acme_private():
    return keys.generate_private_key()


@pytest.fixture(scope="session")
def other_private():
    return keys.generate_private_key()
