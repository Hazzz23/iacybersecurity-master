"""Cliente para crear QR CoDi y consultar el estado de sus pagos."""

from __future__ import annotations

import base64
import binascii
import math
import os
import time
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests
from dotenv import load_dotenv

API_BASE_URL = "https://api.pey.mx"
PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = PACKAGE_DIR.parent


class PeyError(RuntimeError):
    """Error general de configuración o comunicación con pey."""


class PeyConfigError(PeyError):
    """Falta o no es válida la configuración local."""


class PeyAPIError(PeyError):
    """La API respondió con error."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _read_environment() -> None:
    # La configuración dedicada tiene prioridad; el .env raíz queda como respaldo.
    load_dotenv(PACKAGE_DIR / ".env", override=False)
    load_dotenv(PROJECT_DIR / ".env", override=False)


def _normalize_amount(amount: int | float | str | Decimal) -> Decimal:
    try:
        value = Decimal(str(amount))
    except (InvalidOperation, ValueError):
        raise ValueError("El monto debe ser un número válido.") from None
    if not value.is_finite() or value < 0:
        raise ValueError("El monto debe ser un número mayor o igual a cero.")
    return value


class PeyClient:
    """Cliente HTTP de la API CoDi pública de pey."""

    def __init__(
        self,
        api_key: str,
        bank_account_id: str | None = None,
        *,
        session: Any | None = None,
        base_url: str = API_BASE_URL,
        timeout: float = 20,
    ) -> None:
        if not api_key or not api_key.strip():
            raise PeyConfigError("Falta PEY_API_KEY.")
        if timeout <= 0 or not math.isfinite(timeout):
            raise ValueError("El timeout debe ser positivo.")
        self.api_key = api_key.strip()
        self.bank_account_id = (
            bank_account_id.strip() if bank_account_id and bank_account_id.strip() else None
        )
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = session or requests.Session()

    @classmethod
    def from_env(cls) -> PeyClient:
        """Carga la configuración local o las variables ya exportadas."""
        _read_environment()
        bank_account_id = os.getenv("PEY_BANK_ACCOUNT_ID", "").strip()
        return cls(
            os.getenv("PEY_API_KEY", ""),
            bank_account_id or None,
        )

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}/{path.lstrip('/')}"
        try:
            response = self.session.request(
                method,
                url,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise PeyAPIError(
                f"No se pudo conectar con pey ({type(exc).__name__})."
            ) from exc

        try:
            data = response.json()
        except ValueError:
            data = {}

        if not 200 <= response.status_code < 300:
            detail = "Respuesta de error sin descripción."
            if isinstance(data, dict):
                error = data.get("error", {})
                if isinstance(error, dict):
                    detail = str(error.get("message") or detail)
            raise PeyAPIError(
                f"pey respondió HTTP {response.status_code}: {detail}",
                status_code=response.status_code,
            )
        if not isinstance(data, dict):
            raise PeyAPIError("pey devolvió una respuesta JSON inesperada.")
        return data

    def create_qr(
        self,
        amount: int | float | str | Decimal,
        *,
        concept: str,
        expiration: int = 600,
        num_ref: str = "1",
        generate_image: bool = True,
    ) -> dict[str, Any]:
        value = _normalize_amount(amount)
        if not isinstance(concept, str) or len(concept) > 40:
            raise ValueError("El concepto debe ser texto de hasta 40 caracteres.")
        if isinstance(expiration, bool) or not isinstance(expiration, int):
            raise ValueError("La expiración debe ser un número entero de segundos.")
        if expiration < 0 or (expiration != 0 and expiration < 360):
            raise ValueError("La expiración debe ser 0 o al menos 360 segundos.")
        if not isinstance(num_ref, str) or not (1 <= len(num_ref) <= 7):
            raise ValueError("La referencia debe tener de 1 a 7 dígitos.")
        if not num_ref.isdigit():
            raise ValueError("La referencia solo puede contener dígitos.")

        payload = {
            "amount": float(value),
            "concept": concept,
            "expiration": expiration,
            "numRef": num_ref,
            "generateImage": bool(generate_image),
        }
        if self.bank_account_id:
            payload["bankAccountId"] = self.bank_account_id
        data = self._request_json("POST", "/codi/qr", payload=payload)
        if not data.get("id") or not data.get("qrString"):
            raise PeyAPIError("La respuesta de pey no contiene el ID o la cadena del QR.")
        return data

    def get_qr_transactions(self, qr_id: str) -> list[dict[str, Any]]:
        if not qr_id:
            raise ValueError("Falta el ID del QR CoDi.")
        encoded_id = quote(qr_id, safe="")
        data = self._request_json("GET", f"/transaction/codi/qr/{encoded_id}")
        items = data.get("items")
        if not isinstance(items, list):
            raise PeyAPIError("pey no devolvió la lista de transacciones del QR.")
        return [item for item in items if isinstance(item, dict)]

    def wait_for_payment(
        self,
        qr_id: str,
        *,
        timeout_seconds: int = 300,
        poll_interval: float = 3,
    ) -> dict[str, Any] | None:
        if timeout_seconds < 0:
            raise ValueError("El tiempo de espera no puede ser negativo.")
        if poll_interval <= 0 or not math.isfinite(poll_interval):
            raise ValueError("El intervalo de consulta debe ser positivo.")

        deadline = time.monotonic() + timeout_seconds
        while True:
            for transaction in self.get_qr_transactions(qr_id):
                if transaction.get("status") == "PAID":
                    return transaction
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(poll_interval, remaining))


def save_qr_png(qr_response: dict[str, Any], path: str | Path) -> Path:
    """Guarda el PNG base64 devuelto por pey y nunca reemplaza archivos."""
    image_data = qr_response.get("qrImage")
    if not isinstance(image_data, str) or not image_data:
        raise PeyAPIError("pey no incluyó la imagen PNG del QR.")
    if image_data.startswith("data:") and "," in image_data:
        image_data = image_data.split(",", 1)[1]
    try:
        png_bytes = base64.b64decode(image_data, validate=True)
    except (binascii.Error, ValueError):
        raise PeyAPIError("La imagen QR recibida de pey no es base64 válido.") from None
    if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise PeyAPIError("La imagen QR recibida de pey no es un PNG válido.")

    output = Path(path).expanduser()
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as image_file:
        image_file.write(png_bytes)
    return output
