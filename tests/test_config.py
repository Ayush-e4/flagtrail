import pytest

from flagtrail.config import Config


def test_secret_read_from_file(tmp_path, monkeypatch):
    secret = tmp_path / "token"
    secret.write_text("s3cret-from-a-docker-secret\n")
    monkeypatch.setenv("FLAGTRAIL_API_TOKEN_FILE", str(secret))
    assert Config.from_env().api_token == "s3cret-from-a-docker-secret"


def test_plain_variable_wins_over_file(tmp_path, monkeypatch):
    secret = tmp_path / "token"
    secret.write_text("from-file")
    monkeypatch.setenv("FLAGTRAIL_WEBHOOK_SECRET_FILE", str(secret))
    monkeypatch.setenv("FLAGTRAIL_WEBHOOK_SECRET", "from-env")
    assert Config.from_env().webhook_secret == "from-env"


def test_missing_secret_file_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("FLAGTRAIL_FLAGSMITH_TOKEN_FILE", str(tmp_path / "absent"))
    with pytest.raises(ValueError, match="FLAGTRAIL_FLAGSMITH_TOKEN_FILE"):
        Config.from_env()


def test_file_suffix_only_for_secrets(tmp_path, monkeypatch):
    other = tmp_path / "origin"
    other.write_text("evil.example/log")
    monkeypatch.setenv("FLAGTRAIL_ORIGIN_FILE", str(other))
    assert Config.from_env().origin is None


def test_trusted_keys_from_file(tmp_path, monkeypatch):
    keys = tmp_path / "keys"
    keys.write_text("a+1+x, b+2+y\n")
    monkeypatch.setenv("FLAGTRAIL_TRUSTED_KEYS_FILE", str(keys))
    assert Config.from_env().trusted_keys == ["a+1+x", "b+2+y"]
