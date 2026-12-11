from __future__ import annotations

import base64
from collections import deque
from decimal import Decimal

import pytest

from pey_codi.client import PeyAPIError, PeyClient, PeyConfigError, save_qr_png
from pey_codi.demo import validate_demo_amount


class FakeResponse:
    def __init__(self, data, status_code=200):
        self._data = data
        self.status_code = status_code

    def json(self):
        if isinstance(self._data, Exception):
            raise self._data
        return self._data


class FakeSession:
    def __init__(self, responses):
        self.responses = deque(responses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        result = self.responses.popleft()
        if isinstance(result, Exception):
            raise result
        return result


def make_client(responses=()):
    session = FakeSession(responses)
    client = PeyClient(
        "test-key-never-used-for-network",
        "account-test-123",
        session=session,
    )
    return client, session


def test_client_loads_credentials_from_environment(monkeypatch):
    monkeypatch.setattr("pey_codi.client.load_dotenv", lambda *_a, **_k: False)
    monkeypatch.setenv("PEY_API_KEY", "local-test-key")
    monkeypatch.setenv("PEY_BANK_ACCOUNT_ID", "local-account-id")
    client = PeyClient.from_env()
    assert client.api_key == "local-test-key"
    assert client.bank_account_id == "local-account-id"


def test_client_requires_api_key_but_allows_linked_account(monkeypatch):
    monkeypatch.setattr("pey_codi.client.load_dotenv", lambda *_a, **_k: False)
    monkeypatch.delenv("PEY_API_KEY", raising=False)
    monkeypatch.delenv("PEY_BANK_ACCOUNT_ID", raising=False)
    with pytest.raises(PeyConfigError, match="PEY_API_KEY"):
        PeyClient.from_env()

    monkeypatch.setenv("PEY_API_KEY", "local-test-key")
    client = PeyClient.from_env()
    assert client.bank_account_id is None


def test_create_qr_posts_expected_payload_and_account():
    client, session = make_client(
        [
            FakeResponse({"id": "QR123", "qrString": "qr-data"}),
            FakeResponse({"id": "QR456", "qrString": "qr-data"}),
        ]
    )
    client.create_qr(
        Decimal("0.01"),
        concept="Prueba",
        expiration=600,
        num_ref="123",
    )
    method, url, kwargs = session.calls[0]
    assert method == "POST"
    assert url == "https://api.pey.mx/codi/qr"
    assert kwargs["json"] == {
        "amount": 0.01,
        "concept": "Prueba",
        "expiration": 600,
        "numRef": "123",
        "generateImage": True,
        "bankAccountId": "account-test-123",
    }

    linked_client = PeyClient(
        "test-key-never-used-for-network",
        None,
        session=session,
    )
    linked_client.create_qr(0.01, concept="Prueba")
    assert "bankAccountId" not in session.calls[1][2]["json"]


def test_create_qr_uses_bearer_auth():
    client, session = make_client(
        [FakeResponse({"id": "QR123", "qrString": "qr-data"})]
    )
    client.create_qr(0.01, concept="Prueba")
    headers = session.calls[0][2]["headers"]
    assert headers["Authorization"] == "Bearer test-key-never-used-for-network"
    assert headers["Accept"] == "application/json"


def test_amount_validation_rejects_negative_and_non_finite():
    client, _ = make_client()
    for amount in (-0.01, "NaN", "not-a-number"):
        with pytest.raises(ValueError):
            client.create_qr(amount, concept="Prueba")


def test_expiration_validation_requires_zero_or_at_least_six_minutes():
    client, _ = make_client()
    for expiration in (-1, 1, 359, 600.0, True):
        with pytest.raises(ValueError):
            client.create_qr(0.01, concept="Prueba", expiration=expiration)


def test_concept_is_limited_to_forty_characters():
    client, _ = make_client()
    with pytest.raises(ValueError, match="40 caracteres"):
        client.create_qr(0.01, concept="x" * 41)


def test_reference_must_be_one_to_seven_digits():
    client, _ = make_client()
    for num_ref in ("", "12345678", "12A"):
        with pytest.raises(ValueError):
            client.create_qr(0.01, concept="Prueba", num_ref=num_ref)


def test_create_qr_requires_id_and_qr_string_in_response():
    client, _ = make_client([FakeResponse({"qrString": "qr-data"})])
    with pytest.raises(PeyAPIError, match="ID o la cadena"):
        client.create_qr(0.01, concept="Prueba")


def test_qr_transactions_use_documented_endpoint():
    client, session = make_client([FakeResponse({"items": []})])
    assert client.get_qr_transactions("QR 123") == []
    method, url, _ = session.calls[0]
    assert method == "GET"
    assert url == "https://api.pey.mx/transaction/codi/qr/QR%20123"


def test_api_error_does_not_echo_api_key():
    client, _ = make_client(
        [FakeResponse({"error": {"message": "Solicitud inválida"}}, 400)]
    )
    with pytest.raises(PeyAPIError) as raised:
        client.create_qr(0.01, concept="Prueba")
    assert "HTTP 400" in str(raised.value)
    assert "test-key-never-used-for-network" not in str(raised.value)


def test_save_qr_png_decodes_png_image(tmp_path):
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"fake-png-payload"
    encoded = base64.b64encode(png_bytes).decode("ascii")
    output = save_qr_png({"qrImage": encoded}, tmp_path / "qr.png")
    assert output.read_bytes() == png_bytes


def test_save_qr_png_rejects_invalid_data_and_preserves_existing_file(tmp_path):
    invalid = base64.b64encode(b"not an image").decode("ascii")
    with pytest.raises(PeyAPIError, match="no es un PNG"):
        save_qr_png({"qrImage": invalid}, tmp_path / "new.png")

    output = tmp_path / "existing.png"
    output.write_bytes(b"keep this file")
    valid_png = base64.b64encode(b"\x89PNG\r\n\x1a\nrest").decode("ascii")
    with pytest.raises(FileExistsError):
        save_qr_png({"qrImage": valid_png}, output)
    assert output.read_bytes() == b"keep this file"


def test_wait_for_payment_polls_until_paid(monkeypatch):
    client, session = make_client(
        [
            FakeResponse({"items": [{"status": "PENDING"}]}),
            FakeResponse({"items": [{"status": "PAID", "id": "TX123"}]}),
        ]
    )
    monkeypatch.setattr("pey_codi.client.time.monotonic", lambda: 0)
    monkeypatch.setattr("pey_codi.client.time.sleep", lambda _seconds: None)
    payment = client.wait_for_payment("QR123", timeout_seconds=10)
    assert payment == {"status": "PAID", "id": "TX123"}
    assert len(session.calls) == 2


def test_demo_amount_is_capped_at_one_peso():
    assert validate_demo_amount("0.01") == Decimal("0.01")
    assert validate_demo_amount("1.00") == Decimal("1.00")
    with pytest.raises(ValueError, match="1.00"):
        validate_demo_amount("1.01")
    with pytest.raises(ValueError):
        validate_demo_amount("0")
