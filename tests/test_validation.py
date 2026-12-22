import pytest
from npss.validation import parse_ports, validate_target

def test_ports_deduplicate(): assert parse_ports('80,22,80,443') == [22,80,443]
def test_range(): assert parse_ports('20-22') == [20,21,22]
@pytest.mark.parametrize('value',['0','65536','90-20','abc','1-5000'])
def test_invalid_ports(value):
    with pytest.raises(ValueError): parse_ports(value)
def test_loopback(): assert validate_target('127.0.0.1') == '127.0.0.1'
