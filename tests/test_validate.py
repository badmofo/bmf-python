"""Tests for bmf.validate (validators, ParamSpec, validate_dict)."""
import datetime
import pytest

from bmf.validate import Validators as V, ParamSpec as P, validate_dict, ValidationError


def run(spec, value):
    """Run a single ParamSpec over {'a': value} and return the cleaned value."""
    return validate_dict({'a': value}, [spec])['a']


# ---------------------------------------------------------------------------
# individual validators
# ---------------------------------------------------------------------------

def test_positive_negative():
    assert V.positive(5) == 5
    with pytest.raises(ValidationError):
        V.positive(-1)
    assert V.negative(-5) == -5
    with pytest.raises(ValidationError):
        V.negative(1)


def test_strip():
    assert V.strip('  hi  ') == 'hi'
    assert V.strip(None) is None


def test_str_to_int():
    assert V.str_to_int(' 42 ') == 42
    assert V.str_to_int('') is None
    with pytest.raises(ValidationError):
        V.str_to_int('abc')


def test_str_to_bool():
    assert V.str_to_bool('false') is False
    assert V.str_to_bool('FALSE') is False
    assert V.str_to_bool('0') is False
    assert V.str_to_bool('1') is True
    assert V.str_to_bool('true') is True
    assert V.str_to_bool('') is None
    assert V.str_to_bool(None) is None


def test_iso_date():
    assert V.iso_date('2015-12-20') == datetime.datetime(2015, 12, 20)
    assert V.iso_date('') is None
    with pytest.raises(ValidationError):
        V.iso_date('2015-13-20')


def test_iso_date_str():
    assert V.iso_date_str('2015-12-20') == '2015-12-20'
    with pytest.raises(ValidationError):
        V.iso_date_str('nope')


def test_iso_datetime():
    assert V.iso_datetime('2015-12-20 13:14:15') == datetime.datetime(2015, 12, 20, 13, 14, 15)
    assert V.iso_datetime('2015-12-20') == datetime.datetime(2015, 12, 20)
    with pytest.raises(ValidationError):
        V.iso_datetime('garbage')


def test_decimal():
    from decimal import Decimal
    assert V.decimal('1.5') == Decimal('1.5')
    assert V.decimal(1.5) == Decimal('1.5')
    assert V.decimal(2) == Decimal('2')


def test_uuid_validator():
    u = '7f2151e2-8f2e-4fb9-b3e9-ca9ffd41eebf'
    assert V.uuid(u.upper()) == u
    with pytest.raises(ValidationError):
        V.uuid('not-a-uuid')


def test_random_uuid():
    assert V.random_uuid('7f2151e2-8f2e-4fb9-b3e9-ca9ffd41eebf')
    with pytest.raises(ValidationError):
        V.random_uuid('00000000-0000-4fb9-b3e9-ca9ffd41eebf')
    with pytest.raises(ValidationError):
        V.random_uuid('7f2151e2-8f2e-4fb9-b3e9-000000000000')


def test_phone():
    assert V.e123_intl_phone('+12025550123') == '+12025550123'
    with pytest.raises(ValidationError):
        V.e123_intl_phone('2025550123')


def test_hex():
    assert V.hex('DEADbeef00') == 'DEADbeef00'
    assert V.hex('') is None
    with pytest.raises(ValidationError):
        V.hex('deadbee')  # odd length
    with pytest.raises(ValidationError):
        V.hex('xyz')


def test_email():
    assert V.email(' a@b.com ') == 'a@b.com'
    assert V.email('') is None
    with pytest.raises(ValidationError):
        V.email('not-an-email')


def test_emails():
    assert V.emails('a@b.com a@i-a.com') == 'a@b.com\na@i-a.com'
    assert V.emails('B@b.com a@b.com') == 'a@b.com\nb@b.com'  # sorted + lowercased + deduped
    with pytest.raises(ValidationError):
        V.emails('a@com b@b.com')


def test_cidr_list():
    # functionally valid input is accepted and both networks are preserved
    out = V.cidr_list('10.0.0.0/8, 192.168.0.0/16')
    assert out.split() == ['10.0.0.0/8', '192.168.0.0/16']
    assert V.cidr_list(None) is None
    with pytest.raises(ValidationError):
        V.cidr_list('not-a-cidr')


@pytest.mark.xfail(strict=True, reason="BUG: cidr_list replaces ',' with ' ' but does not collapse "
                                       "whitespace, leaving a double space after 'a, b'")
def test_cidr_list_spacing_normalized():
    assert V.cidr_list('10.0.0.0/8, 192.168.0.0/16') == '10.0.0.0/8 192.168.0.0/16'


def test_regex_factory():
    digits = V.regex(r'\d+')
    assert digits('123') == '123'
    assert digits(None) is None
    with pytest.raises(ValidationError):
        digits('abc')


def test_length_factory():
    f = V.length(3, min_length=2)
    assert f('ab') == 'ab'
    assert f('abc') == 'abc'
    assert f(None) is None
    with pytest.raises(ValidationError):
        f('abcd')
    with pytest.raises(ValidationError):
        f('a')


def test_one_of_factory():
    f = V.one_of('a', 'b')
    assert f('a') == 'a'
    assert f(None) is None
    with pytest.raises(ValidationError):
        f('c')


# ---------------------------------------------------------------------------
# ParamSpec / validate_dict
# ---------------------------------------------------------------------------

def test_paramspec_types():
    assert run(P('a', 's'), 'hi') == 'hi'
    assert run(P('a', 'i'), 5) == 5
    assert run(P('a', 'f'), 1.5) == 1.5
    assert run(P('a', 'a'), [1, 2]) == [1, 2]
    assert run(P('a', 'o'), {'x': 1}) == {'x': 1}
    assert run(P('a', 'b'), True) is True


def test_paramspec_type_mismatch():
    with pytest.raises(ValidationError):
        run(P('a', 'i'), 'not-an-int')
    with pytest.raises(ValidationError):
        run(P('a', 's'), 123)


@pytest.mark.xfail(strict=True, reason="BUG: type 'i' uses numbers.Integral, and bool is a subclass "
                                       "of int, so booleans wrongly pass integer validation")
def test_paramspec_bool_not_accepted_as_int():
    # A boolean should not satisfy an integer ('i') spec.
    with pytest.raises(ValidationError):
        run(P('a', 'i'), True)


def test_validate_dict_mandatory_missing():
    with pytest.raises(ValidationError):
        validate_dict({}, [P('a', 's')])


def test_validate_dict_default_applied():
    out = validate_dict({}, [P('a', 's', default='fallback')])
    assert out['a'] == 'fallback'


def test_validate_dict_none_default_bypasses_checks():
    # value equal to default short-circuits validation (per code comment)
    out = validate_dict({'a': None}, [P('a', 's', V.strip, default=None)])
    assert out['a'] is None


def test_validate_dict_aliases():
    spec = P(('a', 'alias1', 'alias2'), 's')
    assert validate_dict({'alias2': 'x'}, [spec])['a'] == 'x'


def test_validate_dict_chained_validators():
    spec = P('a', 's', [V.strip, V.length(3)])
    assert validate_dict({'a': ' foo '}, [spec])['a'] == 'foo'
    with pytest.raises(ValidationError):
        validate_dict({'a': ' foobar '}, [spec])


def test_validation_error_includes_parameter_name():
    try:
        run(P('myparam', 'i'), 'bad')
    except ValidationError as e:
        assert e.parameter == 'myparam'
        assert 'myparam' in str(e)
    else:
        pytest.fail('expected ValidationError')
