"""Demo de terminal: crea un QR CoDi, lo guarda y espera el pago."""

from __future__ import annotations

import argparse
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Sequence

from .client import PeyClient, PeyError, save_qr_png


def validate_demo_amount(value: str | Decimal) -> Decimal:
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError):
        raise ValueError("El monto debe ser un número válido.") from None
    if not amount.is_finite() or amount <= 0:
        raise ValueError("El monto de la demo debe ser mayor que cero.")
    if amount > Decimal("1.00"):
        raise ValueError("La demo limita el cobro a 1.00 MXN.")
    return amount


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Crea un QR CoDi de pey y espera la confirmación del pago."
    )
    parser.add_argument("--amount", default="0.01", help="Monto en MXN (máximo 1.00).")
    parser.add_argument("--wait", type=int, default=300, help="Segundos de espera.")
    parser.add_argument("--qr-png", default="qr.png", help="Ruta nueva para guardar el QR.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        amount = validate_demo_amount(args.amount)
        if args.wait < 0:
            raise ValueError("--wait no puede ser negativo.")
        output_path = Path(args.qr_png).expanduser()
        if output_path.exists():
            raise FileExistsError(
                f"{output_path} ya existe; elige otro nombre para conservarlo."
            )

        client = PeyClient.from_env()
        qr = client.create_qr(
            amount,
            concept="Demo Hackaton Mexico 2026",
            expiration=600,
            num_ref="1",
            generate_image=True,
        )
        saved_path = save_qr_png(qr, output_path)
        print(f"QR creado: {qr['id']}")
        print(f"Imagen guardada en: {saved_path}")
        print("Escanea el QR y confirma el pago desde tu app bancaria.")

        payment = client.wait_for_payment(qr["id"], timeout_seconds=args.wait)
        if payment is None:
            print("No se confirmó el pago dentro del tiempo indicado.")
            return 2
        print("Pagado")
        return 0
    except (PeyError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
