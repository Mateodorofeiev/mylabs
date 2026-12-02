"""Тести HTTP-клієнта: підміняється requests.get, мережі немає."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAYLOAD = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}


def make_response(status=200):
    response = Mock(spec=requests.Response)
    response.status_code = status
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = PAYLOAD
    return response


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   ", "\t\n"])
def test_blank_key_means_no_key(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)
    assert "apiKey" not in api_client.build_headers()


def test_headers_with_fake_key_stripped(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-key-123",
    }


def test_fetch_uses_expected_request(monkeypatch):
    response = make_response()
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == PAYLOAD

    fake_get.assert_called_once_with(
        URL,
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_api_key_header(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")
    fake_get = Mock(return_value=make_response())
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    api_client.fetch_response("CVE-2099-10001")
    headers = fake_get.call_args.kwargs["headers"]
    assert headers["apiKey"] == "fake-key-123"
    assert "fake-key-123" not in str(fake_get.call_args.args)
    assert "apiKey" not in fake_get.call_args.kwargs["params"]


def test_http_error_propagates(monkeypatch):
    response = make_response(500)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "boom", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(requests.exceptions.HTTPError):
        api_client.fetch_response("CVE-2099-10001")


@pytest.mark.parametrize("status", [204, 301, 302])
def test_unexpected_status(monkeypatch, status):
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=make_response(status))
    )
    with pytest.raises(api_client.UnexpectedStatusError) as info:
        api_client.fetch_response("CVE-2099-10001")
    assert info.value.status_code == status


def test_invalid_json(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response("CVE-2099-10001")


@pytest.mark.parametrize(
    "error", [requests.exceptions.Timeout, requests.exceptions.ConnectionError]
)
def test_network_errors_propagate(monkeypatch, error):
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=error("x")))
    with pytest.raises(error):
        api_client.fetch_response("CVE-2099-10001")


def test_real_network_is_blocked():
    with pytest.raises(AttributeError):
        requests.Session().request("GET", URL)
