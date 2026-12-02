"""Тести командного інтерфейсу."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client
from labs.lab04 import main as cli

CVE = "CVE-2099-10001"


def run(capsys, argv):
    code = cli.main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture
def no_network(monkeypatch):
    fake = Mock(side_effect=AssertionError("мережевий запит у локальному режимі"))
    monkeypatch.setattr(cli.api_client, "fetch_response", fake)
    return fake


def test_local_mode_success(capsys, sample_path, no_network):
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(sample_path)])
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["decision"] == "review"
    assert report["variant"] == 5
    assert report["observed"] == "HIGH"
    no_network.assert_not_called()


def test_local_mode_requests_not_called(monkeypatch, capsys, sample_path):
    fake_get = Mock()
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    assert run(capsys, ["--cve", CVE, "--input", str(sample_path)])[0] == 0
    fake_get.assert_not_called()


def test_invalid_json_file(capsys, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(bad)])
    assert (code, out) == (1, "")
    assert "JSON" in err
    assert "Traceback" not in err


def test_non_utf8_file(capsys, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe\x00")
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(bad)])
    assert (code, out) == (1, "")
    assert err


def test_missing_file(capsys, tmp_path):
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(tmp_path / "no.json")])
    assert (code, out) == (1, "")
    assert "файл" in err
    assert "Traceback" not in err


def test_not_found_exit_zero(capsys, tmp_path):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    code, out, _ = run(capsys, ["--cve", CVE, "--input", str(path)])
    assert code == 0
    assert json.loads(out)["decision"] == "not_found"


def test_structure_error_exit_one(capsys, tmp_path):
    path = tmp_path / "wrong.json"
    path.write_text("[]", encoding="utf-8")
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(path)])
    assert (code, out) == (1, "")
    assert err


def test_cve_mismatch_exit_one(capsys, sample_path):
    code, out, err = run(
        capsys, ["--cve", "CVE-2099-99999", "--input", str(sample_path)]
    )
    assert (code, out) == (1, "")
    assert err


@pytest.mark.parametrize(
    "value", ["cve-2099-10001", "CVE-99-10001", "CVE-2099-123", "CVE-2099-10001x", ""]
)
def test_invalid_cve_argument(value):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--cve", value])
    assert exc.value.code == 2


def test_missing_cve_argument():
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "5", None, 5.0])
def test_invalid_variant_number(monkeypatch, capsys, sample_path, variant):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", variant)
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(sample_path)])
    assert (code, out) == (2, "")
    assert err


def test_other_variant_changes_rule(monkeypatch, capsys, sample_path):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 8)
    code, out, _ = run(capsys, ["--cve", CVE, "--input", str(sample_path)])
    assert code == 0
    assert json.loads(out)["decision"] == "other"


def test_network_mode_success(monkeypatch, capsys, sample_payload):
    fake = Mock(return_value=sample_payload)
    monkeypatch.setattr(cli.api_client, "fetch_response", fake)
    code, out, _ = run(capsys, ["--cve", CVE])
    assert code == 0
    fake.assert_called_once_with(CVE)
    assert json.loads(out)["decision"] == "review"


def test_ensure_ascii_false(monkeypatch, capsys, sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["descriptions"] = [{"lang": "en", "value": "Тестовий опис"}]
    monkeypatch.setattr(cli.api_client, "fetch_response", lambda _: sample_payload)
    _, out, _ = run(capsys, ["--cve", CVE])
    assert "Тестовий опис" in out


def http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("secret body", response=response)


@pytest.mark.parametrize(
    "error, fragment",
    [
        (requests.exceptions.ConnectionError("host secret"), "з'єднання"),
        (requests.exceptions.Timeout("secret"), "очікування"),
        (requests.exceptions.ConnectTimeout("secret"), "очікування"),
        (http_error(404), "404"),
        (http_error(500), "500"),
        (requests.exceptions.JSONDecodeError("bad", "{", 1), "JSON"),
        (api_client.UnexpectedStatusError(301), "301"),
        (requests.exceptions.RequestException("secret"), "запиту"),
    ],
)
def test_network_errors(monkeypatch, capsys, error, fragment):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=error))
    code, out, err = run(capsys, ["--cve", CVE])
    assert (code, out) == (1, "")
    assert fragment in err
    assert "secret" not in err
    assert "fake-key-123" not in err
    assert "Traceback" not in err


def test_http_404_is_not_not_found(monkeypatch, capsys):
    monkeypatch.setattr(
        cli.api_client, "fetch_response", Mock(side_effect=http_error(404))
    )
    code, out, _ = run(capsys, ["--cve", CVE])
    assert code == 1
    assert "not_found" not in out


def test_load_response(sample_path):
    assert load_ok(sample_path)["format"] == "NVD_CVE"


def load_ok(path):
    return cli.load_response(path)
