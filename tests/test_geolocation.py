# =============================================================================
#   tests/test_geolocation.py — PhantomEye v1.4
#
#   Unit tests for geolocation.py — IP geolocation via ip-api.com.
#   Run with: pytest tests/test_geolocation.py -v
# =============================================================================

import json
import os
import sys
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from io import BytesIO
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def mock_env(tmp_path):
    with (
        patch("phantomeye.core.config.LOG_DIR", str(tmp_path / "logs")),
        patch("phantomeye.core.config.FEEDS_DIR", str(tmp_path / "feeds")),
        patch("phantomeye.core.config.LOG_FILE", str(tmp_path / "phantom_eye.log")),
        patch("phantomeye.core.config.DB_PATH", str(tmp_path / "phantom_eye.db")),
    ):
        os.makedirs(str(tmp_path / "logs"), exist_ok=True)
        os.makedirs(str(tmp_path / "feeds"), exist_ok=True)
        yield


from phantomeye.intel.geolocation import _geo_cache, geolocate_ip


@pytest.fixture(autouse=True)
def clear_geo_cache():
    _geo_cache.clear()
    yield
    _geo_cache.clear()


def _make_response(data: dict) -> BytesIO:
    """Create a mock HTTP response body from a dict."""
    body = json.dumps(data).encode("utf-8")
    bio = BytesIO(body)
    bio.status = 200
    bio.read = bio.read
    return bio


class TestGeolocateIP:
    def test_successful_lookup(self):
        payload = {
            "success": True,
            "country": "United Kingdom",
            "city": "London",
            "connection": {
                "asn": 2856,
                "isp": "BT",
                "org": "BT Public Internet Service",
            },
        }
        mock_resp = _make_response(payload)
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = lambda s, *a: None
        with patch("phantomeye.intel.geolocation.urllib.request.urlopen", return_value=mock_resp):
            result = geolocate_ip("1.2.3.4")
        assert result is not None
        assert result["country"] == "United Kingdom"
        assert result["city"] == "London"
        assert result["isp"] == "BT"
        assert result["org"] == "BT Public Internet Service"
        assert result["as_number"] == "AS2856 BT Public Internet Service"

    def test_second_lookup_uses_cache(self):
        payload = {
            "success": True,
            "country": "United Kingdom",
            "city": "London",
            "connection": {"asn": 2856, "isp": "BT", "org": "BT"},
        }
        mock_resp = _make_response(payload)
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = lambda s, *a: None
        with patch("phantomeye.intel.geolocation.urllib.request.urlopen", return_value=mock_resp) as mock_open:
            geolocate_ip("1.2.3.4")
            geolocate_ip("1.2.3.4")
        assert mock_open.call_count == 1

    def test_failed_status(self):
        payload = {"success": False, "message": "reserved range"}
        mock_resp = _make_response(payload)
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = lambda s, *a: None
        with patch("phantomeye.intel.geolocation.urllib.request.urlopen", return_value=mock_resp):
            result = geolocate_ip("192.168.1.1")
        assert result is None

    def test_timeout_returns_none(self):
        with patch(
            "phantomeye.intel.geolocation.urllib.request.urlopen",
            side_effect=TimeoutError("timed out"),
        ):
            result = geolocate_ip("1.2.3.4")
        assert result is None

    def test_network_error_returns_none(self):
        with patch(
            "phantomeye.intel.geolocation.urllib.request.urlopen",
            side_effect=urllib.error.URLError("network unreachable"),
        ):
            result = geolocate_ip("1.2.3.4")
        assert result is None

    def test_invalid_json_returns_none(self):
        bad_resp = BytesIO(b"not json at all")
        bad_resp.__enter__ = lambda s: s
        bad_resp.__exit__ = lambda s, *a: None
        with patch("phantomeye.intel.geolocation.urllib.request.urlopen", return_value=bad_resp):
            result = geolocate_ip("1.2.3.4")
        assert result is None

    def test_missing_fields_use_defaults(self):
        payload = {"success": True}
        mock_resp = _make_response(payload)
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = lambda s, *a: None
        with patch("phantomeye.intel.geolocation.urllib.request.urlopen", return_value=mock_resp):
            result = geolocate_ip("1.2.3.4")
        assert result is not None
        assert result["country"] == "Unknown"
        assert result["city"] == "Unknown"
        assert result["isp"] == "Unknown"
        assert result["org"] == "Unknown"
        assert result["as_number"] == "Unknown"
