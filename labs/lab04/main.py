"""Консольна утиліта перегляду запису CVE в NVD (лабораторна робота №4)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


class _CliError(Exception):
    """Помилка з готовим повідомленням для stderr."""


def _cve_id(value: str) -> str:
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "очікується формат CVE-РРРР-NNNN (великими літерами)"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Перегляд запису CVE в NVD")
    parser.add_argument("--cve", required=True, type=_cve_id, help="ідентифікатор CVE")
    parser.add_argument("--input", help="локальний JSON-файл відповіді NVD")
    return parser


def load_response(path: str | Path) -> Any:
    """Читає UTF-8 JSON-файл із відповіддю NVD."""
    with Path(path).open(encoding="utf-8") as file:
        return json.load(file)


def _is_valid_variant(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 15


def _fetch_remote(cve_id: str) -> Any:
    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.JSONDecodeError:
        raise _CliError("NVD повернув некоректний JSON.") from None
    except requests.exceptions.HTTPError as exc:
        response = exc.response
        code = response.status_code if response is not None else "невідомий"
        raise _CliError(f"NVD повернув HTTP-помилку (статус {code}).") from None
    except requests.exceptions.Timeout:
        raise _CliError("Перевищено час очікування відповіді NVD.") from None
    except requests.exceptions.ConnectionError:
        raise _CliError("Не вдалося встановити з'єднання з NVD.") from None
    except api_client.UnexpectedStatusError as exc:
        raise _CliError(f"Неочікуваний HTTP-статус: {exc.status_code}.") from None
    except requests.exceptions.RequestException:
        raise _CliError("Помилка під час виконання запиту до NVD.") from None


def _get_payload(args: argparse.Namespace) -> Any:
    if args.input:
        try:
            return load_response(args.input)
        except OSError:
            raise _CliError("Не вдалося прочитати вхідний файл.") from None
        except ValueError:
            raise _CliError("Вхідний файл не є коректним UTF-8 JSON.") from None
    return _fetch_remote(args.cve)


def main(argv: list[str] | None = None) -> int:
    """Точка входу CLI. Повертає код завершення (0, 1 або 2)."""
    if not _is_valid_variant(VARIANT_NUMBER):
        print("Номер варіанта має бути цілим числом від 1 до 15.", file=sys.stderr)
        return 2
    args = build_parser().parse_args(argv)
    try:
        payload = _get_payload(args)
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except _CliError as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Помилка перевірки даних: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
