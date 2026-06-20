"""Tests for bmf.util pure/standalone helpers."""
import datetime
import os
import pytest

from bmf import util


# ---------------------------------------------------------------------------
# simple data helpers
# ---------------------------------------------------------------------------

def test_project():
    d = {'a': 1, 'b': 2, 'c': 3}
    assert util.project(d, ['a', 'c']) == {'a': 1, 'c': 3}
    assert util.project(d, []) == {}
    assert util.project({}, ['a']) == {}


def test_ms_is_int_and_reasonable():
    now = util.ms()
    assert isinstance(now, int)
    # within a decade of the test-writing epoch, sanity bound
    assert now > 1_500_000_000_000


def test_strip_accents():
    assert util.strip_accents('café') == 'cafe'
    assert util.strip_accents('naïve résumé') == 'naive resume'
    assert util.strip_accents('abc') == 'abc'
    with pytest.raises(AssertionError):
        util.strip_accents(b'bytes')


def test_uuid_and_is_uuid():
    u = util.uuid()
    assert util.is_uuid(u)
    assert util.is_uuid('7f2151e2-8f2e-4fb9-b3e9-ca9ffd41eebf')
    assert not util.is_uuid('not-a-uuid')
    assert not util.is_uuid('7F2151E2-8F2E-4FB9-B3E9-CA9FFD41EEBF'.replace('-', ''))
    assert not util.is_uuid(123)


@pytest.mark.xfail(strict=True, reason="BUG: random_text uses Python-2 bytes.encode('base64'); "
                                       "crashes with AttributeError on Python 3")
def test_random_text():
    # documented contract: returns a string of the requested length
    out = util.random_text(8)
    assert isinstance(out, str)
    assert len(out) == 8


def test_initialize_2d_shape():
    grid = util.initialize_2d(2, 3, value=0)
    assert len(grid) == 3            # rows
    assert all(len(row) == 2 for row in grid)  # cols
    assert grid == [[0, 0], [0, 0], [0, 0]]


def test_initialize_2d_independent_rows():
    grid = util.initialize_2d(2, 2)
    grid[0][0] = 'x'
    assert grid[1][0] is None  # rows must not be aliased


# ---------------------------------------------------------------------------
# json/dumps
# ---------------------------------------------------------------------------

def test_dumps_basic_and_newline():
    out = util.dumps({'a': 1})
    assert out.endswith('\n')
    assert '"a"' in out


def test_dumps_serializes_dates():
    out = util.dumps({'d': datetime.date(2020, 1, 2)})
    assert '2020-01-02' in out
    out2 = util.dumps({'d': datetime.datetime(2020, 1, 2, 3, 4, 5)})
    assert '2020-01-02 03:04:05' in out2


# ---------------------------------------------------------------------------
# pin / text utilities
# ---------------------------------------------------------------------------

def test_generate_pin_number_length_and_digits():
    for length in (4, 8, 12):
        pin = util.generate_pin_number(length)
        assert pin.isdigit()
        assert len(pin) == length


def test_mysql_utf8_strips_4byte():
    assert util.mysql_utf8('hello') == 'hello'
    assert util.mysql_utf8('a\U0001F600b') == 'ab'  # emoji removed


def test_as_bytes():
    assert util.as_bytes('abc') == b'abc'
    assert util.as_bytes(b'abc') == b'abc'


# ---------------------------------------------------------------------------
# datetime helpers (depend on dateutil)
# ---------------------------------------------------------------------------

def test_ms_to_datetime_roundtrip():
    ms = 1_577_934_245_000  # 2020-01-02 03:04:05 UTC
    dt = util.ms_to_datetime(ms)
    assert dt.year == 2020 and dt.month == 1 and dt.day == 2
    assert dt.hour == 3 and dt.minute == 4 and dt.second == 5


def test_format_ms():
    out = util.format_ms(1_577_934_245_000)
    assert out == '2020-01-02 03:04:05'


def test_parse_datetime_to_ms():
    ms = util.parse_datetime_to_ms('2020-01-02 03:04:05')
    assert util.format_ms(ms) == '2020-01-02 03:04:05'


@pytest.mark.xfail(strict=True, reason="BUG: datetime_to_ms returns a float because of "
                                       "'dt.microsecond / 1000' (Python 3 true division)")
def test_datetime_to_ms_type():
    # milliseconds should be an integer count, not a float
    ms = util.datetime_to_ms(datetime.datetime(2020, 1, 2, 3, 4, 5))
    assert isinstance(ms, int)


# ---------------------------------------------------------------------------
# misc collection helpers
# ---------------------------------------------------------------------------

def test_recursive_update():
    original = {'a': 1, 'nested': {'x': 1, 'y': 2}}
    util.recursive_update(original, {'b': 2, 'nested': {'y': 20, 'z': 30}})
    assert original == {'a': 1, 'b': 2, 'nested': {'x': 1, 'y': 20, 'z': 30}}


def test_recursive_update_empty():
    original = {'a': 1}
    util.recursive_update(original, None)
    assert original == {'a': 1}


def test_first():
    assert util.first([0, '', None, 3, 4]) == 3
    assert util.first([], default='x') == 'x'
    assert util.first([0, 0], default='d') == 'd'
    assert util.first([1, 2, 3], key=lambda x: x > 1) == 2


def test_rows_to_csv():
    out = util.rows_to_csv([['a', 'b'], [1, 2]])
    assert 'a,b' in out
    assert '1,2' in out


def test_rows_to_csv_delimiter():
    out = util.rows_to_csv([['a', 'b']], delimiter='\t')
    assert 'a\tb' in out


# ---------------------------------------------------------------------------
# AttrDict
# ---------------------------------------------------------------------------

def test_attrdict_access():
    d = util.AttrDict({'a': 1})
    assert d.a == 1
    d.b = 2
    assert d['b'] == 2
    assert d.copy() == {'a': 1, 'b': 2}
    assert isinstance(d.copy(), util.AttrDict)


def test_attrdict_missing_key():
    d = util.AttrDict()
    with pytest.raises(KeyError):
        _ = d.missing


# ---------------------------------------------------------------------------
# JsonShelf
# ---------------------------------------------------------------------------

def test_jsonshelf_persistence(tmp_path):
    path = str(tmp_path / 'shelf.json')
    shelf = util.JsonShelf(path)
    shelf['key'] = 'value'
    shelf['n'] = 42
    # reload from disk into a fresh instance
    shelf2 = util.JsonShelf(path)
    assert shelf2['key'] == 'value'
    assert shelf2['n'] == 42
    assert len(shelf2) == 2
    del shelf2['key']
    assert 'key' not in util.JsonShelf(path)


# ---------------------------------------------------------------------------
# filesystem helpers
# ---------------------------------------------------------------------------

def test_get_files_recursive(tmp_path):
    (tmp_path / 'a').mkdir()
    (tmp_path / 'a' / 'f1.txt').write_text('x')
    (tmp_path / 'f2.txt').write_text('y')
    files = util.get_files_recursive(str(tmp_path))
    names = sorted(os.path.basename(f) for f in files)
    assert names == ['f1.txt', 'f2.txt']


def test_delete_path(tmp_path):
    f = tmp_path / 'file.txt'
    f.write_text('x')
    util.delete_path(str(f))
    assert not f.exists()
    d = tmp_path / 'sub'
    d.mkdir()
    (d / 'inner.txt').write_text('y')
    util.delete_path(str(d))
    assert not d.exists()
    # deleting a non-existent path is a no-op
    util.delete_path(str(tmp_path / 'nope'))


def test_find_subdir_in_parent(tmp_path):
    (tmp_path / 'target').mkdir()
    start = tmp_path / 'a' / 'b'
    start.mkdir(parents=True)
    fake_file = start / 'script.py'
    fake_file.write_text('')
    found = util.find_subdir_in_parent(str(fake_file), 'target', levels=3)
    assert found.endswith('target')
    with pytest.raises(Exception):
        util.find_subdir_in_parent(str(fake_file), 'does-not-exist', levels=2)


def test_signalproof_sleep_completes():
    import time
    start = time.time()
    util.signalproof_sleep(0.1)
    assert time.time() - start >= 0.1


# ---------------------------------------------------------------------------
# crypto helpers (pycryptodomex)
# ---------------------------------------------------------------------------

def test_kdf_length():
    key = util.kdf('secret', 16)
    assert isinstance(key, bytes)
    assert len(key) == 16


def test_aes_encrypt_decrypt_roundtrip():
    ct = util.aes_encrypt(b'hello world', 'password')
    assert util.aes_decrypt(ct, 'password') == b'hello world'


def test_aes_decrypt_wrong_password():
    ct = util.aes_encrypt(b'secret', 'right')
    assert util.aes_decrypt(ct, 'wrong') is None


@pytest.mark.xfail(strict=True, reason="BUG: TicketMinter is Python-2 code: AES.new() without a "
                                       "mode, bytes+str concat, and .encode/.decode('hex')")
def test_ticket_minter_roundtrip():
    tm = util.TicketMinter('secret-key')
    ticket = tm.mint()
    assert tm.verify(ticket)
    assert not tm.verify('00000000-0000-0000-0000-000000000000')
