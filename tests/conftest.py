"""Block all network access while tests run.

The block is installed when pytest starts, before any test module is imported.
Each attempt raises an error and is also recorded, so the test fails even if
the code under test catches the error.
"""

import socket

import pytest

ATTEMPTS = []


class NetworkBlocked(RuntimeError):
    pass


def _block(name):
    def blocked(*args, **kwargs):
        ATTEMPTS.append(name)
        raise NetworkBlocked(f"tests must not use the network ({name})")
    return blocked


for _name in ("connect", "connect_ex", "sendto", "bind"):
    setattr(socket.socket, _name, _block(_name))
for _name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex",
              "gethostbyaddr"):
    setattr(socket, _name, _block(_name))


@pytest.fixture(autouse=True)
def fail_on_network_use():
    ATTEMPTS.clear()
    yield
    assert not ATTEMPTS, f"network access attempted: {ATTEMPTS}"
