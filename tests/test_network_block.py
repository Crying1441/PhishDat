import socket
import urllib.request

import pytest
from conftest import ATTEMPTS


def test_network_attempts_are_blocked_and_recorded():
    with pytest.raises(RuntimeError):
        socket.create_connection(("192.0.2.1", 80))
    with pytest.raises(RuntimeError):
        socket.getaddrinfo("mail.example", 80)
    with socket.socket() as sock, pytest.raises(RuntimeError):
        sock.connect(("127.0.0.1", 9))
    with pytest.raises(RuntimeError):
        urllib.request.urlopen("http://mail.example/")
    assert len(ATTEMPTS) == 4
    ATTEMPTS.clear()  # these attempts were on purpose


def test_swallowed_attempt_still_fails_the_test():
    """The fixture checks ATTEMPTS, so hiding the error doesn't help."""
    try:
        socket.create_connection(("192.0.2.1", 80))
    except RuntimeError:
        pass
    assert ATTEMPTS
    ATTEMPTS.clear()
