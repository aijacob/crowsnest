"""Tests never touch the network. A check that opens its own socket gets a refusal, unless the server is local."""

import socket

import pytest

_connect = socket.create_connection


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def connect(address, *args, **kw):
        if address[0] in ("127.0.0.1", "::1", "localhost"):
            return _connect(address, *args, **kw)
        raise ConnectionRefusedError(f"a test tried to reach {address[0]}")

    monkeypatch.setattr(socket, "create_connection", connect)
