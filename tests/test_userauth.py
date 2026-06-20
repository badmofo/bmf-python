"""Tests for the non-DB parts of bmf.bottleplugin.userauth."""
import pytest

from bmf.bottleplugin.userauth import (
    permissions_check,
    PasswordPolicy,
    scrypt_kdf,
    NullLockoutManager,
    UserAuthPlugin,
    require_permission,
)


def test_permissions_check():
    assert permissions_check('read', 'read write') is True
    assert permissions_check('read write', 'write') is True   # any-of semantics
    assert permissions_check('delete', 'read write') is False
    assert permissions_check('', 'read') is False
    assert permissions_check('read', '') is False
    assert permissions_check(None, None) is False


def test_password_policy_check():
    pp = PasswordPolicy()
    assert pp.check_password('abc12345') is None          # ok
    assert 'characters' in pp.check_password('a1')        # too short
    assert 'digit' in pp.check_password('abcdefgh')       # no digit
    assert 'alphabetic' in pp.check_password('12345678')  # no letter


def test_password_policy_generate():
    pp = PasswordPolicy()
    for _ in range(20):
        pw = pp.generate_password()
        # generated passwords must satisfy the policy itself
        assert pp.check_password(pw) is None
        assert len(pw) == 8


def test_scrypt_kdf_deterministic_and_hex():
    salt = '00112233445566778899aabbccddeeff'
    h1 = scrypt_kdf('password', salt)
    h2 = scrypt_kdf('password', salt)
    assert h1 == h2
    assert len(h1) == 32  # 16 bytes hex-encoded
    int(h1, 16)  # valid hex
    assert scrypt_kdf('other', salt) != h1


def test_null_lockout_manager():
    m = NullLockoutManager()
    assert m.get_lockouts(1) == []
    assert m.is_locked_out('1.2.3.4', 1) is None
    # these must be callable no-ops
    m.clear_lockouts(1)
    m.authentication_attempt('1.2.3.4', 1, False)


def test_require_permission_decorator():
    @require_permission('admin')
    def handler():
        return 'ok'
    assert handler.permission == 'admin'
    assert handler() == 'ok'


def test_generate_xsrf_token_stable():
    plugin = UserAuthPlugin('secret', None, None, None)
    session_id = 'a' * 32
    t1 = plugin.generate_xsrf_token(session_id)
    t2 = plugin.generate_xsrf_token(session_id)
    assert t1 == t2
    assert len(t1) == 32
    # different session -> different token
    assert plugin.generate_xsrf_token('b' * 32) != t1
