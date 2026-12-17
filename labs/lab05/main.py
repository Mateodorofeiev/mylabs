"""Точка входу: python -m labs.lab05.main --input-dir ... --output-dir ..."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import CalculationError, analyze, clean_records
from labs.lab05.parsing import PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

INPUT_FILES = ("page_1.html", "page_2.html")

# Поріг T для y для кожного варіанта (розділ 5 методички).
THRESHOLDS = {
    1: 1000,
    2: 20000,
    3: 500,
    4: 5000,
    5: 50,
    6: 20000,
    7: 24,
    8: 500,
    9: 15,
    10: 20,
    11: 50,
    12: 35,
    13: 400,
    14: 30,
    15: 500,
}


class UserError(Exception):
    """Помилка, яку варто показати користувачу без трасування."""


def read_utf8(path: Path) -> str:
    if not path.is_file():
        raise UserError(f"Не знайдено файл: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise UserError(f"Файл {path} не у кодуванні UTF-8: {exc}") from exc


def prepare_output_dir(output_dir: Path) -> None:
    if output_dir.exists() and not output_dir.is_dir():
        raise UserError(f"Шлях {output_dir} існує і не є каталогом")
    if output_dir.is_dir() and any(output_dir.iterdir()):
        raise UserError(
            f"Каталог {output_dir} не порожній. Оберіть новий або порожній каталог."
        )
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise UserError(f"Не вдалося створити каталог {output_dir}: {exc}") from exc


def write_outputs(output_dir: Path, result) -> None:
    try:
        result.clean.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
        result.rejected.to_csv(
            output_dir / "rejected.csv", index=False, encoding="utf-8"
        )
        result.group_summary.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        text = json.dumps(result.summary, ensure_ascii=False, indent=2, allow_nan=False)
        (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")
    except OSError as exc:
        raise UserError(
            f"Не вдалося записати результати в {output_dir}: {exc}. Результат неповний."
        ) from exc


def run(input_dir: Path, output_dir: Path, variant: int, threshold: float) -> None:
    frames = []
    for name in INPUT_FILES:
        html = read_utf8(input_dir / name)
        try:
            frames.append(parse_page(html, name))
        except PageStructureError as exc:
            raise UserError(f"Помилка структури сторінки: {exc}") from exc
    raw = pd.concat(frames, ignore_index=True)

    cleaned = clean_records(raw)
    if cleaned.quality["clean_count"] == 0:
        raise UserError("Після очищення не лишилося придатних рядків.")

    try:
        result = analyze(
            cleaned.clean,
            cleaned.rejected,
            cleaned.quality,
            variant=variant,
            threshold=threshold,
        )
    except CalculationError as exc:
        raise UserError(f"Помилка обчислення: {exc}") from exc

    prepare_output_dir(output_dir)
    write_outputs(output_dir, result)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Лабораторна робота 5")
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    threshold = THRESHOLDS.get(VARIANT_NUMBER)
    if threshold is None:
        print(f"Невідомий номер варіанта: {VARIANT_NUMBER}", file=sys.stderr)
        return 1
    try:
        run(args.input_dir, args.output_dir, VARIANT_NUMBER, threshold)
    except UserError as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1
    print(f"Готово. Результати записано в {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
