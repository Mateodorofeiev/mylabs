"""Розбір HTML-сторінок у первинні записи (без читання файлів і без аналізу)."""

from __future__ import annotations

import pandas as pd
from bs4 import BeautifulSoup

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"

COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(ValueError):
    """Сторінка не має очікуваної структури."""


def _text(element, selector: str) -> str:
    """Повертає текст вкладеного елемента або порожній рядок, якщо його немає."""
    found = element.select_one(selector)
    if found is None:
        return ""
    return found.get_text(" ", strip=True)


def parse_page(html: str, source_file: str) -> pd.DataFrame:
    """Розбирає HTML і повертає картки контейнера як первинну таблицю.

    Парсер не читає файли та не перетворює числа. Поля зберігаються як рядки.
    """
    soup = BeautifulSoup(html, "html.parser")

    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"У файлі {source_file} немає контейнера {CONTAINER_SELECTOR}"
        )

    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(f"У файлі {source_file} немає карток {CARD_SELECTOR}")

    records: list[dict[str, object]] = []
    for card_index, card in enumerate(cards, start=1):
        time_tag = card.select_one("time")
        observed_at = ""
        if time_tag is not None:
            observed_at = (time_tag.get("datetime") or "").strip()

        records.append(
            {
                "source_file": source_file,
                "card_index": card_index,
                "record_id": (card.get("data-id") or "").strip(),
                "observed_at": observed_at,
                "group": _text(card, ".group"),
                "x": _text(card, ".x"),
                "y": _text(card, ".y"),
            }
        )

    return pd.DataFrame(records, columns=COLUMNS)
