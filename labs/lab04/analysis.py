"""Перевірка відповіді NVD та правило аналізу за варіантом."""

from __future__ import annotations

import math
from typing import Any

ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}


VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}


class DataError(ValueError):
    """Відповідь або запис порушують контракт даних."""


def _non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DataError(f"Поле {name} має бути непорожнім рядком")
    return value


def _optional_str(mapping: dict[str, Any], key: str, name: str) -> str | None:
    """None, якщо поля немає; інакше перевіряє, що це непорожній рядок."""
    if key not in mapping:
        return None
    return _non_empty_str(mapping[key], name)


def _select_description(cve: dict[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise DataError("Поле descriptions має бути списком")
    chosen = None
    for item in descriptions:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("lang"), str)
            or not isinstance(item.get("value"), str)
        ):
            raise DataError("Елемент descriptions має містити рядки lang і value")
        if chosen is None and item["lang"] == "en" and item["value"].strip():
            chosen = item["value"]
    return chosen


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Перший Primary, інакше перший елемент; None — якщо оцінки v3.1 немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise DataError("Поле metrics має бути словником")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise DataError("Поле cvssMetricV31 має бути списком")
    if not items:
        return None
    if not all(isinstance(item, dict) for item in items):
        raise DataError("Елементи cvssMetricV31 мають бути словниками")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _validate_score(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DataError("baseScore має бути числом")
    if not math.isfinite(value) or not 0 <= value <= 10:
        raise DataError("baseScore має бути скінченним числом від 0 до 10")
    return value


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    Внутрішній запис — словник із ключами:
      cve_id, vuln_status (str | None), description (str | None),
      score (число | None), score_source (str | None),
      cvss_version (str | None), vector (str | None),
      cvss_data (копія вибраного cvssData | None).
    Для Rejected, відсутнього статусу та браку оцінки v3.1 поля оцінки — None.
    Піднімає DataError (підклас ValueError), якщо структура порушує контракт.
    """
    if not isinstance(payload, dict):
        raise DataError("Відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        raise DataError("vulnerabilities має бути списком із 0 або 1 елемента")
    if not vulnerabilities:
        return None
    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise DataError("Елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise DataError("Ідентифікатор у відповіді не збігається із запитаним")

    status = _optional_str(cve, "vulnStatus", "vulnStatus")
    record: dict[str, Any] = {
        "cve_id": cve_id,
        "vuln_status": status,
        "description": _select_description(cve),
        "score": None,
        "score_source": None,
        "cvss_version": None,
        "vector": None,
        "cvss_data": None,
    }
    if status is None or status == "Rejected":
        return record

    metric = _select_metric(cve)
    if metric is None:
        return record
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise DataError("cvssData має бути словником")
    record["score"] = _validate_score(cvss_data.get("baseScore"))
    record["score_source"] = _optional_str(metric, "source", "source")
    record["vector"] = _optional_str(cvss_data, "vectorString", "vectorString")
    version = _optional_str(cvss_data, "version", "version")
    if version is not None and version != "3.1":
        raise DataError("Підтримується лише CVSS версії 3.1")
    record["cvss_version"] = version
    record["cvss_data"] = dict(cvss_data)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    if (
        not isinstance(variant, int)
        or isinstance(variant, bool)
        or variant not in VARIANT_RULES
    ):
        raise DataError("Номер варіанта має бути цілим числом від 1 до 15")
    threshold, field, expected = VARIANT_RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    if record["vuln_status"] is None or record["score"] is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = record["cvss_version"]
    report["score"] = record["score"]
    report["score_source"] = record["score_source"]
    report["vector"] = record["vector"]
    cvss_data = record["cvss_data"]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise DataError(f"Недопустиме значення поля {field}")
    report["observed"] = observed
    matches = record["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
