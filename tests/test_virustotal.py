import json
import os
import sys
from io import BytesIO
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    from phantomeye.core import config, database

    log_dir = tmp_path / "logs"
    feeds_dir = tmp_path / "feeds"
    log_dir.mkdir()
    feeds_dir.mkdir()
    monkeypatch.setattr(config, "LOG_DIR", str(log_dir))
    monkeypatch.setattr(config, "FEEDS_DIR", str(feeds_dir))
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "phantom_eye.db"))
    monkeypatch.setattr(config, "VIRUSTOTAL_ENABLED", False)
    database.init_database()
    yield tmp_path


def _response(payload, status=200):
    bio = BytesIO(json.dumps(payload).encode("utf-8"))
    bio.status = status
    bio.__enter__ = lambda s: s
    bio.__exit__ = lambda s, *a: None
    return bio


VT_DATA = {
    "data": {
        "attributes": {
            "last_analysis_stats": {
                "malicious": 5,
                "suspicious": 1,
                "harmless": 60,
                "undetected": 4,
            },
            "reputation": -10,
            "last_analysis_date": 1760000000,
        }
    }
}


class TestVirusTotal:
    def test_hash_validation(self):
        from phantomeye.core.utils import is_valid_hash

        assert is_valid_hash("a" * 32)
        assert is_valid_hash("A" * 40)
        assert is_valid_hash("0123456789abcdef" * 4)
        assert not is_valid_hash("xyz")
        assert not is_valid_hash("a" * 31)

    def test_ip_lookup_success(self, env, monkeypatch):
        from phantomeye.intel import virustotal

        monkeypatch.setenv("PHANTOMEYE_VT_API_KEY", "test-key")
        with patch("phantomeye.intel.virustotal.urllib.request.urlopen", return_value=_response(VT_DATA)) as mock_open:
            result = virustotal.lookup_virustotal("8.8.8.8", "ip")
        assert result["found"] is True
        assert result["malicious"] == 5
        assert result["suspicious"] == 1
        assert result["harmless"] == 60
        assert result["reputation"] == -10
        assert "ip_addresses/8.8.8.8" in result["link"]
        request = mock_open.call_args.args[0]
        assert "ip_addresses/8.8.8.8" in request.full_url
        assert request.headers.get("X-apikey") == "test-key"

    def test_domain_and_file_endpoints(self, env, monkeypatch):
        from phantomeye.intel import virustotal

        monkeypatch.setenv("PHANTOMEYE_VT_API_KEY", "test-key")
        with patch("phantomeye.intel.virustotal.urllib.request.urlopen", return_value=_response(VT_DATA)) as mock_open:
            virustotal.lookup_virustotal("example.com", "domain")
            virustotal.lookup_virustotal("a" * 32, "file")
        assert "domains/example.com" in mock_open.call_args_list[0].args[0].full_url
        assert "files/" + "a" * 32 in mock_open.call_args_list[1].args[0].full_url

    def test_not_found_returns_found_false(self, env, monkeypatch):
        import urllib.error

        from phantomeye.intel import virustotal

        monkeypatch.setenv("PHANTOMEYE_VT_API_KEY", "test-key")
        err = urllib.error.HTTPError("https://www.virustotal.com", 404, "Not Found", {}, None)
        with patch("phantomeye.intel.virustotal.urllib.request.urlopen", side_effect=err):
            result = virustotal.lookup_virustotal("8.8.8.8", "ip")
        assert result["found"] is False
        assert "error" not in result
        assert "note" in result

    def test_http_error_and_network_error_are_nonfatal(self, env, monkeypatch):
        import urllib.error

        from phantomeye.intel import virustotal

        monkeypatch.setenv("PHANTOMEYE_VT_API_KEY", "test-key")
        err = urllib.error.HTTPError("https://www.virustotal.com", 429, "Too Many Requests", {}, None)
        with patch("phantomeye.intel.virustotal.urllib.request.urlopen", side_effect=err):
            result = virustotal.lookup_virustotal("8.8.8.8", "ip")
        assert "HTTP 429" in result["error"]
        with patch("phantomeye.intel.virustotal.urllib.request.urlopen", side_effect=OSError("offline")):
            result = virustotal.lookup_virustotal("8.8.8.8", "ip")
        assert "error" in result

    def test_missing_key_and_invalid_value(self, env, monkeypatch):
        from phantomeye.intel import virustotal

        monkeypatch.delenv("PHANTOMEYE_VT_API_KEY", raising=False)
        assert "PHANTOMEYE_VT_API_KEY" in virustotal.lookup_virustotal("8.8.8.8", "ip")["error"]
        monkeypatch.setenv("PHANTOMEYE_VT_API_KEY", "key")
        assert "error" in virustotal.lookup_virustotal("bad input", "ip")
        assert "error" in virustotal.lookup_virustotal("1.2.3.4", "unknown")

    def test_enrich_only_when_enabled(self, env, monkeypatch):
        from phantomeye.core import settings
        from phantomeye.intel import virustotal

        monkeypatch.setenv("PHANTOMEYE_VT_API_KEY", "key")
        result = {"found": False, "value": "8.8.8.8", "type": "ip", "error": None}
        assert "virustotal" not in virustotal.enrich_with_virustotal(dict(result))
        settings.set_values({"virustotal_enabled": True})
        with patch("phantomeye.intel.virustotal.urllib.request.urlopen", return_value=_response(VT_DATA)):
            enriched = virustotal.enrich_with_virustotal(dict(result))
        assert enriched["virustotal"]["malicious"] == 5

    def test_lookup_accepts_file_hash_and_formats_vt(self, env, monkeypatch):
        from phantomeye.intel import lookup, virustotal

        result = lookup.lookup_ioc("a" * 32)
        assert result["type"] == "file"
        assert result["error"] is None
        assert result["found"] is False

        monkeypatch.setenv("PHANTOMEYE_VT_API_KEY", "key")
        with patch("phantomeye.intel.virustotal.urllib.request.urlopen", return_value=_response(VT_DATA)):
            result["virustotal"] = virustotal.lookup_virustotal("a" * 32, "file")
        text = lookup.format_lookup_result(result)
        assert "VirusTotal" in text
        assert "5 malicious" in text
        assert "sent to virustotal.com" in text
