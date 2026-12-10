"""The ECDH groups of the SSL context follow the TLS version (DEV-4698)."""

from unittest.mock import MagicMock

import pytest

from iso15118.shared import security


@pytest.mark.parametrize("tls_1_3, groups", [(True, []), (False, ["prime256v1"])])
def test_client_context_groups(monkeypatch, tls_1_3, groups) -> None:
    """TLS 1.3-enabled: OpenSSL's configured list stays. TLS 1.2-only: prime256v1."""
    context = MagicMock()
    monkeypatch.setattr(security.ssl, "SSLContext", lambda *a, **k: context)
    monkeypatch.setattr(security, "SSLContext", lambda *a, **k: context)
    monkeypatch.setattr(security, "is_tls_1_3_enabled", lambda: tls_1_3)
    monkeypatch.setattr(security, "get_PKI_PATH", lambda: "/pki")
    monkeypatch.setattr(security, "load_priv_key_pass", lambda path: b"")

    assert security.get_ssl_context(server_side=False) is context
    assert [c.args[0] for c in context.set_ecdh_curve.call_args_list] == groups
