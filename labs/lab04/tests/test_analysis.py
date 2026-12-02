"""Тести перевірки даних і правила варіанта 5 (score >= 7.0 і C == HIGH)."""

import copy

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE = "CVE-2099-10001"
VARIANT = 5


def report_for(payload, variant=VARIANT):
    return build_report(extract_record(payload, CVE), CVE, variant)


@pytest.mark.parametrize(
    "score, conf, expected",
    [
        (6.9, "HIGH", "other"),  # нижче порога
        (7.0, "HIGH", "review"),  # на порозі
        (7.1, "HIGH", "review"),  # вище порога
        (10, "HIGH", "review"),  # верхня межа, ціле число
        (9.8, "LOW", "other"),  # висока оцінка, невідповідна ознака
        (9.8, "NONE", "other"),
        (7.0, "LOW", "other"),
        (0, "NONE", "other"),
    ],
)
def test_threshold_and_field(make_payload, make_metric, score, conf, expected):
    payload = make_payload(metrics=[make_metric(score=score, conf=conf)])
    assert report_for(payload)["decision"] == expected


def test_review_report_content(sample_payload):
    report = report_for(sample_payload)
    assert report == {
        "cve_id": CVE,
        "variant": 5,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 7.0,
            "field": "confidentialityImpact",
            "expected": "HIGH",
        },
        "observed": "HIGH",
        "decision": "review",
    }


@pytest.mark.parametrize(
    "variant, expected",
    [(1, "review"), (5, "review"), (7, "review"), (8, "other"), (15, "other")],
)
def test_sample_decision_per_variant(sample_payload, variant, expected):
    assert report_for(sample_payload, variant)["decision"] == expected


def test_not_found():
    payload = {"totalResults": 0, "vulnerabilities": []}
    assert extract_record(payload, CVE) is None
    report = build_report(None, CVE, VARIANT)
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE
    assert report["variant"] == 5
    assert report["rule"]["field"] == "confidentialityImpact"
    for key in (
        "description", "vuln_status", "cvss_version", "score",
        "score_source", "vector", "observed",
    ):  # fmt: skip
        assert report[key] is None


def test_rejected_ignores_high_score(make_payload, make_metric):
    payload = make_payload(metrics=[make_metric(score=9.8)], status="Rejected")
    report = report_for(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient(make_payload):
    report = report_for(make_payload(status=None))
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] is not None
    assert report["score"] is None


def test_missing_metrics_variants(sample_payload):
    for mutate in (
        lambda cve: cve.pop("metrics"),
        lambda cve: cve["metrics"].pop("cvssMetricV31"),
        lambda cve: cve["metrics"].update(cvssMetricV31=[]),
    ):
        payload = copy.deepcopy(sample_payload)
        mutate(payload["vulnerabilities"][0]["cve"])
        report = report_for(payload)
        assert report["decision"] == "insufficient_data"
        assert report["score"] is None


def test_missing_required_field(make_payload, make_metric):
    metric = make_metric()
    del metric["cvssData"]["confidentialityImpact"]
    report = report_for(make_payload(metrics=[metric]))
    assert report["decision"] == "insufficient_data"
    assert report["observed"] is None
    assert report["score"] == 9.8


@pytest.mark.parametrize("bad", [None, "MEDIUM", "high", 5, ["HIGH"]])
def test_invalid_field_value(make_payload, make_metric, bad):
    payload = make_payload(metrics=[make_metric(conf=bad)])
    with pytest.raises(ValueError):
        report_for(payload)


@pytest.mark.parametrize(
    "bad", ["9.8", True, False, None, float("nan"), float("inf"), 10.1, -0.1]
)
def test_invalid_score(make_payload, make_metric, bad):
    payload = make_payload(metrics=[make_metric(score=bad)])
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


def test_missing_score_is_error(make_payload, make_metric):
    metric = make_metric()
    del metric["cvssData"]["baseScore"]
    with pytest.raises(ValueError):
        extract_record(make_payload(metrics=[metric]), CVE)


def test_primary_has_priority_over_earlier_secondary(make_payload, make_metric):
    secondary = make_metric(score=3.0, conf="LOW", mtype="Secondary", source="s")
    primary = make_metric(score=8.0, conf="HIGH", mtype="Primary", source="p")
    report = report_for(make_payload(metrics=[secondary, primary]))
    assert report["score"] == 8.0
    assert report["score_source"] == "p"
    assert report["decision"] == "review"


def test_first_metric_used_without_primary(make_payload, make_metric):
    first = make_metric(score=8.0, mtype="Secondary", source="first")
    second = make_metric(score=2.0, conf="LOW", mtype="Secondary", source="second")
    report = report_for(make_payload(metrics=[first, second]))
    assert report["score_source"] == "first"
    assert report["score"] == 8.0


def test_optional_report_fields_become_none(make_payload, make_metric):
    metric = make_metric()
    del metric["source"]
    del metric["cvssData"]["version"]
    del metric["cvssData"]["vectorString"]
    report = report_for(make_payload(metrics=[metric]))
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["decision"] == "review"


@pytest.mark.parametrize(
    "path, bad",
    [
        (("cvssData", "version"), "3.0"),
        (("cvssData", "version"), 3.1),
        (("cvssData", "vectorString"), ""),
        (("cvssData", "vectorString"), None),
        (("source",), ""),
        (("source",), 5),
        (("cvssData",), None),
        (("cvssData",), []),
    ],
)
def test_invalid_present_optional_fields(make_payload, make_metric, path, bad):
    metric = make_metric()
    target = metric
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = bad
    with pytest.raises(ValueError):
        extract_record(make_payload(metrics=[metric]), CVE)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda cve: cve.update(metrics=None),
        lambda cve: cve.update(metrics=[]),
        lambda cve: cve["metrics"].update(cvssMetricV31=None),
        lambda cve: cve["metrics"].update(cvssMetricV31={}),
        lambda cve: cve["metrics"].update(cvssMetricV31=["x"]),
        lambda cve: cve.update(vulnStatus=""),
        lambda cve: cve.update(vulnStatus=None),
        lambda cve: cve.update(descriptions=None),
        lambda cve: cve.update(descriptions="text"),
        lambda cve: cve.update(descriptions=[{"lang": "en"}]),
        lambda cve: cve.update(descriptions=["x"]),
        lambda cve: cve.update(id="CVE-2099-99999"),
    ],
)
def test_structure_errors(sample_payload, mutate):
    mutate(sample_payload["vulnerabilities"][0]["cve"])
    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE)


@pytest.mark.parametrize(
    "payload",
    [
        [],
        "text",
        None,
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": {}},
        {"vulnerabilities": ["x"]},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [{"cve": []}]},
        {"vulnerabilities": [{"cve": {"id": CVE}}, {"cve": {"id": CVE}}]},
    ],
)
def test_invalid_payload_shape(payload):
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


def test_english_description_selected(sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["descriptions"] = [
        {"lang": "es", "value": "hola"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "first english"},
        {"lang": "en", "value": "second english"},
    ]
    assert extract_record(sample_payload, CVE)["description"] == "first english"
    cve["descriptions"] = [{"lang": "es", "value": "hola"}]
    assert extract_record(sample_payload, CVE)["description"] is None


def test_payload_not_modified(sample_payload):
    before = copy.deepcopy(sample_payload)
    report_for(sample_payload)
    assert sample_payload == before


@pytest.mark.parametrize("variant", [0, 16, -1, True, "5", None, 5.0])
def test_invalid_variant(sample_payload, variant):
    record = extract_record(sample_payload, CVE)
    with pytest.raises(ValueError):
        build_report(record, CVE, variant)
