"""Tests for bottle plugins and simpledb.Row (no DB/network required)."""
import logging
import bottle
import pytest

from bmf.bottleplugin.json import JsonPlugin
from bmf.bottleplugin.nevercache import NeverCachePlugin
from bmf.bottleplugin.errorlogger import ErrorLoggerPlugin
from bmf.simpledb import Row


def call_plugin(plugin, handler, route_callback=None):
    """Apply a plugin to a handler the way bottle would, returning the wrapper."""
    class FakeRoute:
        callback = staticmethod(route_callback or handler)
    return plugin.apply(handler, FakeRoute())


# ---------------------------------------------------------------------------
# JsonPlugin
# ---------------------------------------------------------------------------

def test_json_plugin_serializes_dict():
    bottle.response.bind()
    wrapper = call_plugin(JsonPlugin(), lambda: {'a': 1})
    out = wrapper()
    assert '"a"' in out
    assert bottle.response.content_type == 'application/json'


def test_json_plugin_passes_through_strings():
    bottle.response.bind()
    wrapper = call_plugin(JsonPlugin(), lambda: 'plain')
    assert wrapper() == 'plain'


def test_json_plugin_serializes_list():
    bottle.response.bind()
    wrapper = call_plugin(JsonPlugin(), lambda: [1, 2, 3])
    out = wrapper()
    assert '1' in out and '2' in out


# ---------------------------------------------------------------------------
# NeverCachePlugin
# ---------------------------------------------------------------------------

def test_never_cache_plugin_sets_headers():
    bottle.response.bind()
    wrapper = call_plugin(NeverCachePlugin(), lambda: 'body')
    result = wrapper()
    assert result == 'body'
    cache_control = bottle.response.get_header('Cache-Control')
    assert cache_control == 'no-cache'


# ---------------------------------------------------------------------------
# ErrorLoggerPlugin
# ---------------------------------------------------------------------------

class RecordingLogger:
    def __init__(self):
        self.calls = []

    def exception(self, *args):
        self.calls.append(args)


def test_error_logger_logs_real_exception():
    logger = RecordingLogger()

    def boom():
        raise ValueError('kaboom')

    wrapper = call_plugin(ErrorLoggerPlugin(logger), boom)
    with pytest.raises(ValueError):
        wrapper()
    assert len(logger.calls) == 1


def test_error_logger_ignores_plain_http_error():
    logger = RecordingLogger()

    def not_found():
        raise bottle.HTTPError(404, 'nope')

    wrapper = call_plugin(ErrorLoggerPlugin(logger), not_found)
    with pytest.raises(bottle.HTTPError):
        wrapper()
    # a plain HTTPError (no wrapped exception) must NOT be logged as a 500
    assert logger.calls == []


# ---------------------------------------------------------------------------
# simpledb.Row
# ---------------------------------------------------------------------------

def test_row_attribute_access():
    r = Row([('id', 1), ('name', 'x')])
    assert r.id == 1
    assert r.name == 'x'
    assert r['id'] == 1
    with pytest.raises(AttributeError):
        _ = r.missing
