"""Tests for security helpers (sanitization, headers, upload validation)."""

from __future__ import annotations

import pytest

from app.security import (
    OutboundUrlError,
    UploadValidationError,
    apply_security_headers,
    html_to_text,
    parse_inventory_csv,
    sanitize_html,
    validate_outbound_url,
)


def test_sanitize_removes_script_and_handlers() -> None:
    dirty = '<p>hello</p><script>alert(1)</script><img src=x onerror=alert(1)>'
    clean = sanitize_html(dirty)
    assert "<script" not in clean.lower()
    assert "onerror" not in clean.lower()
    assert "hello" in clean


def test_sanitize_keeps_basic_tags() -> None:
    clean = sanitize_html('<p><strong>bold</strong> <a href="https://example.com">link</a></p>')
    assert "<strong>" in clean
    assert 'href="https://example.com"' in clean


def test_sanitize_empty() -> None:
    assert sanitize_html(None) == ""
    assert sanitize_html("") == ""


def test_html_to_text_strips_markup() -> None:
    text = html_to_text("<p>hello <b>world</b></p><script>x</script>")
    assert "hello" in text.lower()
    assert "world" in text.lower()
    assert "<" not in text
    assert "script" not in text


def test_security_headers_applied() -> None:
    headers: dict[str, str] = {}
    apply_security_headers(headers)
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in headers


def test_parse_inventory_csv_ok() -> None:
    data = b"product,version,vendor,hostname\nApache HTTP Server,2.4.1,Apache,web01\n"
    rows = parse_inventory_csv(data, max_bytes=10_000, max_rows=10)
    assert len(rows) == 1
    assert rows[0]["product"] == "Apache HTTP Server"
    assert rows[0]["version"] == "2.4.1"
    assert rows[0]["vendor"] == "Apache"
    assert rows[0]["hostname"] == "web01"


def test_parse_inventory_csv_alias_headers() -> None:
    rows = parse_inventory_csv(
        b"Name,Ver,Publisher\nApp,1.0,VendorCo\n", max_bytes=10_000, max_rows=10
    )
    assert rows[0]["product"] == "App"
    assert rows[0]["version"] == "1.0"
    assert rows[0]["vendor"] == "VendorCo"


def test_parse_inventory_csv_missing_product_column() -> None:
    with pytest.raises(UploadValidationError):
        parse_inventory_csv(b"foo,bar\n1,2\n", max_bytes=10_000, max_rows=10)


def test_parse_inventory_csv_empty_file() -> None:
    with pytest.raises(UploadValidationError):
        parse_inventory_csv(b"", max_bytes=10_000, max_rows=10)


def test_parse_inventory_csv_size_limit() -> None:
    with pytest.raises(UploadValidationError):
        parse_inventory_csv(b"product\nx\n", max_bytes=3, max_rows=10)


def test_parse_inventory_csv_row_limit() -> None:
    body = "product\n" + "\n".join(f"app{i}" for i in range(5))
    with pytest.raises(UploadValidationError):
        parse_inventory_csv(body.encode(), max_bytes=10_000, max_rows=3)


def test_parse_inventory_csv_blank_product_rejected() -> None:
    with pytest.raises(UploadValidationError):
        parse_inventory_csv(b"product,version\n,1.0\n", max_bytes=10_000, max_rows=10)


def test_parse_inventory_csv_skips_truly_blank_lines() -> None:
    rows = parse_inventory_csv(b"product,version\nApp,1.0\n,\n", max_bytes=10_000, max_rows=10)
    assert len(rows) == 1


def test_parse_inventory_csv_rejects_oversized_field() -> None:
    """A field longer than the column limit is rejected with a clean error."""
    long_product = "x" * 256
    with pytest.raises(UploadValidationError):
        parse_inventory_csv(
            f"product\n{long_product}\n".encode(), max_bytes=10_000, max_rows=10
        )


def test_parse_inventory_csv_handles_parser_error() -> None:
    """A field above csv's limit raises csv.Error; it must not become a 500."""
    huge = "x" * 200_000  # above csv.field_size_limit() (~131 KiB)
    with pytest.raises(UploadValidationError):
        parse_inventory_csv(
            f"product\n{huge}\n".encode(), max_bytes=1_000_000, max_rows=10
        )


def test_resolve_header_map_is_deterministic() -> None:
    from app.security import _resolve_header_map

    # Canonical name wins over an alias when both are present.
    assert _resolve_header_map(["name", "product"])["product"] == "product"
    # Alias preference follows the fixed tuple order (app before program).
    assert _resolve_header_map(["program", "app"])["product"] == "app"


# --- Outbound URL validation (SSRF) ---------------------------------------


def test_validate_outbound_url_rejects_non_https() -> None:
    with pytest.raises(OutboundUrlError):
        validate_outbound_url("http://example.com/inv.csv", resolve=False)


def test_validate_outbound_url_enforces_allowlist() -> None:
    with pytest.raises(OutboundUrlError):
        validate_outbound_url("https://evil.example.com/x", ("good.example.com",), resolve=False)
    # Allowed host passes without resolution.
    assert validate_outbound_url(
        "https://good.example.com/x", ("good.example.com",), resolve=False
    )


def test_validate_outbound_url_blocks_private_address(monkeypatch) -> None:
    import socket

    def fake_getaddrinfo(host, port, **kwargs):  # noqa: ANN001
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(OutboundUrlError):
        validate_outbound_url("https://internal.example.com/inv.csv")


def test_validate_outbound_url_blocks_loopback(monkeypatch) -> None:
    import socket

    def fake_getaddrinfo(host, port, **kwargs):  # noqa: ANN001
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(OutboundUrlError):
        validate_outbound_url("https://localhost/inv.csv")


def test_validate_outbound_url_allows_public_address(monkeypatch) -> None:
    import socket

    def fake_getaddrinfo(host, port, **kwargs):  # noqa: ANN001
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert validate_outbound_url("https://example.com/inv.csv")
