"""Спільні фікстури тестів ЛР №4."""

import copy
import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
CVE_ID = "CVE-2099-10001"
_KEEP = object()


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_path():
    return SAMPLE_PATH


@pytest.fixture
def sample_payload():
    """Нова копія синтетичної відповіді для кожного тесту."""
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def make_metric():
    def _make(score=9.8, conf="HIGH", mtype="Primary", source="nvd@nist.gov"):
        return {
            "source": source,
            "type": mtype,
            "cvssData": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "confidentialityImpact": conf,
                "baseScore": score,
            },
        }

    return _make


@pytest.fixture
def make_payload(sample_payload):
    """Фабрика: глибока копія зразка зі зміненими metrics/статусом."""

    def _make(metrics=_KEEP, status=_KEEP):
        payload = copy.deepcopy(sample_payload)
        cve = payload["vulnerabilities"][0]["cve"]
        if metrics is not _KEEP:
            cve["metrics"] = {"cvssMetricV31": metrics}
        if status is not _KEEP:
            if status is None:
                cve.pop("vulnStatus")
            else:
                cve["vulnStatus"] = status
        return payload

    return _make
