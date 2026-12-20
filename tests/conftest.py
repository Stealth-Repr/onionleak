import base64
import hashlib
import os
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "lab"))
import fakelab  # noqa: E402

from onionleak.context import ScanContext  # noqa: E402
from onionleak.models import parse_target  # noqa: E402
from onionleak.session import OnionSession  # noqa: E402


def make_v3(seed: bytes = b"x") -> str:
    """A syntactically valid v3 onion address (correct checksum) for tests."""
    pub = hashlib.sha256(seed).digest()
    ver = b"\x03"
    chk = hashlib.sha3_256(b".onion checksum" + pub + ver).digest()[:2]
    return base64.b32encode(pub + chk + ver).decode().lower() + ".onion"


@pytest.fixture(scope="session")
def lab():
    urls, servers = fakelab.start(ports={"apache": 0, "nginx": 0, "hardened": 0})
    yield urls
    for s in servers:
        s.shutdown()


@pytest.fixture()
def session():
    return OnionSession(timeout=5, retries=1, backoff=0)


def ctx_for(url: str, session) -> ScanContext:
    return ScanContext(parse_target(url), session)


@pytest.fixture()
def apache(lab, session):
    return ctx_for(lab["svc-apache-leaky"], session)


@pytest.fixture()
def nginx(lab, session):
    return ctx_for(lab["svc-nginx-leaky"], session)


@pytest.fixture()
def hardened(lab, session):
    return ctx_for(lab["svc-hardened"], session)
