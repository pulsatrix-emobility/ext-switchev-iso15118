"""The ECDH group of the SSL context follows the TLS version (DEV-4698)."""

from unittest.mock import MagicMock

import pytest

from iso15118.shared import security


@pytest.mark.parametrize(
    "tls_1_3, group", [(True, "secp521r1"), (False, "prime256v1")]
)
def test_client_context_group(monkeypatch, tls_1_3, group) -> None:
    context = MagicMock()
    monkeypatch.setattr(security.ssl, "SSLContext", lambda *a, **k: context)
    monkeypatch.setattr(security, "SSLContext", lambda *a, **k: context)
    monkeypatch.setattr(security, "is_tls_1_3_enabled", lambda: tls_1_3)
    monkeypatch.setattr(security, "get_PKI_PATH", lambda: "/pki")
    monkeypatch.setattr(security, "load_priv_key_pass", lambda path: b"")

    assert security.get_ssl_context(server_side=False) is context
    context.set_ecdh_curve.assert_called_once_with(group)
