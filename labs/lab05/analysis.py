"""Очищення, зведення та обчислення. Без читання файлів і без HTML."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from scipy import stats

ALLOWED_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# Позначення пропуску y: порожній рядок, "-" або "—" (U+2014).
MISSING_MARKERS = {"", "-", "—"}
MIN_PAIRS_FOR_CORRELATION = 3
TEXT_COLUMNS = ("record_id", "observed_at", "group", "x", "y")


class CalculationError(RuntimeError):
    """Обчислення дало NaN або нескінченність."""


@dataclass
class CleanResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict[str, int]


@dataclass
class AnalysisResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    group_summary: pd.DataFrame
    summary: dict = field(default_factory=dict)


def _is_valid_date(text: str) -> bool:
    if not DATE_PATTERN.match(text):
        return False
    try:
        pd.Timestamp(text)
    except (ValueError, TypeError):
        return False
    return True


def _parse_number(text: str) -> float | None:
    """Перетворює текст на скінченне невід'ємне число або повертає None."""
    normalized = text.strip().replace(",", ".")
    try:
        value = float(normalized)
    except ValueError:
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return value


def _is_missing_y(text: str) -> bool:
    return text in MISSING_MARKERS


def _rejection_reason(row: pd.Series) -> str | None:
    """Повертає причину відхилення або None, якщо рядок придатний."""
    if not row["record_id"]:
        return "порожній record_id"
    if not _is_valid_date(row["observed_at"]):
        return "некоректна дата observed_at"
    if row["group"] not in ALLOWED_GROUPS:
        return "невідома група"
    if _parse_number(row["x"]) is None:
        return "x відсутній або не є скінченним невід'ємним числом"
    if not _is_missing_y(row["y"]) and _parse_number(row["y"]) is None:
        return "y не є скінченним невід'ємним числом"
    return None


def clean_records(raw: pd.DataFrame) -> CleanResult:
    """Застосовує правила розділу 3.3 у заданому порядку."""
    raw = raw.copy()
    for column in TEXT_COLUMNS:
        raw[column] = raw[column].fillna("").astype(str).str.strip()

    reasons = pd.Series(
        [_rejection_reason(row) for _, row in raw.iterrows()],
        index=raw.index,
        dtype=object,
    )
    is_rejected = reasons.notna()

    rejected = raw.loc[is_rejected].copy()
    rejected["reason"] = reasons.loc[is_rejected]
    rejected = rejected.reset_index(drop=True)

    valid = raw.loc[~is_rejected]
    duplicated = valid.duplicated(subset=["record_id"], keep="first")
    duplicate_count = int(duplicated.sum())
    clean = valid.loc[~duplicated].copy().reset_index(drop=True)

    clean["observed_at"] = pd.to_datetime(clean["observed_at"]).dt.strftime("%Y-%m-%d")
    clean["x"] = clean["x"].map(_parse_number).astype(float)
    clean["y"] = (
        clean["y"]
        .map(lambda text: np.nan if _is_missing_y(text) else _parse_number(text))
        .astype(float)
    )

    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": duplicate_count,
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    balance = (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    )
    if quality["raw_count"] != balance:
        raise CalculationError("порушено баланс raw = rejected + duplicate + clean")

    return CleanResult(clean=clean, rejected=rejected, quality=quality)


def _group_summary_row(group: str, frame: pd.DataFrame, threshold: float) -> dict:
    known = frame["y"].dropna()
    has_known = not known.empty
    return {
        "group": group,
        "rows": len(frame),
        "known_y": int(known.size),
        "missing_y": int(frame["y"].isna().sum()),
        "mean_y": float(known.mean()) if has_known else None,
        "median_y": float(known.median()) if has_known else None,
        "above_count": int((known >= threshold).sum()),
    }


def build_group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    rows = [
        _group_summary_row(str(group), frame, threshold)
        for group, frame in clean.groupby("group", sort=True)
    ]
    return pd.DataFrame(
        rows,
        columns=[
            "group",
            "rows",
            "known_y",
            "missing_y",
            "mean_y",
            "median_y",
            "above_count",
        ],
    )


def overall_numpy_stats(clean: pd.DataFrame) -> dict:
    known = clean["y"].dropna().to_numpy(dtype=float)
    if known.size == 0:
        return {"mean_y": None, "std_y": None}

    if not np.all(np.isfinite(known)):
        raise CalculationError("масив відомих y містить NaN або нескінченність")

    mean_y = float(np.mean(known))
    std_y = float(np.std(known, ddof=0))
    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        raise CalculationError("середнє або стандартне відхилення не є скінченним")
    return {"mean_y": mean_y, "std_y": std_y}


def correlation_result(frame: pd.DataFrame) -> dict:
    """Кореляція Пірсона за повними парами (x, y), відібраними однією маскою."""
    complete = frame.loc[frame["x"].notna() & frame["y"].notna(), ["x", "y"]]
    pairs = len(complete)

    if pairs < MIN_PAIRS_FOR_CORRELATION:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}

    x = complete["x"].to_numpy(dtype=float)
    y = complete["y"].to_numpy(dtype=float)
    if np.ptp(x) == 0 or np.ptp(y) == 0:
        return {"pairs": pairs, "r": None, "status": "constant_input"}

    r = float(stats.pearsonr(x, y).statistic)
    if not math.isfinite(r):
        raise CalculationError("коефіцієнт кореляції не є скінченним")
    return {"pairs": pairs, "r": r, "status": "ok"}


def analyze(
    clean: pd.DataFrame,
    rejected: pd.DataFrame,
    quality: dict,
    variant: int,
    threshold: float,
) -> AnalysisResult:
    group_summary = build_group_summary(clean, threshold)
    numpy_summary = overall_numpy_stats(clean)

    by_group = {
        str(group): correlation_result(frame)
        for group, frame in clean.groupby("group", sort=True)
    }
    summary = {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": correlation_result(clean),
            "by_group": by_group,
        },
    }
    return AnalysisResult(
        clean=clean,
        rejected=rejected,
        group_summary=group_summary,
        summary=summary,
    )
