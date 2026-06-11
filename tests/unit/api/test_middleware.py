import hashlib

import pytest

from mindsdb.api.common.middleware import check_auth


def _scramble_func(password, salt):
    """Stand-in for the MySQL scramble function. Returns bytes, like the real one."""
    return hashlib.sha1((password + salt).encode("utf-8")).digest()


SALT = "saltsaltsaltsaltsalt"


class TestCheckAuth:
    """Tests for the MySQL-protocol check_auth password verification."""

    def _config(self, username="mindsdb", password="secret"):
        auth = {"username": username}
        if password is not None:
            auth["password"] = password
        return {"auth": auth}

    def test_correct_raw_password_succeeds(self):
        result = check_auth("mindsdb", b"secret", _scramble_func, SALT, 1, 1, self._config())
        assert result["success"] is True
        assert result["username"] == "mindsdb"

    def test_correct_scrambled_password_succeeds(self):
        scrambled = _scramble_func("secret", SALT)
        result = check_auth("mindsdb", scrambled, _scramble_func, SALT, 1, 1, self._config())
        assert result["success"] is True

    def test_string_password_is_encoded_and_succeeds(self):
        result = check_auth("mindsdb", "secret", _scramble_func, SALT, 1, 1, self._config())
        assert result["success"] is True

    def test_wrong_password_fails(self):
        result = check_auth("mindsdb", b"wrong", _scramble_func, SALT, 1, 1, self._config())
        assert result["success"] is False

    def test_wrong_username_fails(self):
        result = check_auth("attacker", b"secret", _scramble_func, SALT, 1, 1, self._config())
        assert result["success"] is False

    def test_empty_configured_password_accepts_empty_password(self):
        config = self._config(password=None)
        result = check_auth("mindsdb", b"", _scramble_func, SALT, 1, 1, config)
        assert result["success"] is True

    @pytest.mark.parametrize("password", [b"", b"a", b"se", b"secre", b"secretx"])
    def test_near_miss_passwords_fail(self, password):
        result = check_auth("mindsdb", password, _scramble_func, SALT, 1, 1, self._config())
        assert result["success"] is False