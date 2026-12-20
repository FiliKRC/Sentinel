from sentinel.parser import parse_failed_login, parse_file
from datetime import datetime

def test_failed_login_invalid_user():
	line = "Oct 11 14:10:01 server sshd[1201]: Failed password for invalid user admin from 192.168.1.50 port 50122 ssh2"
	
	result = parse_failed_login(line)

	assert result["event"] == "failed_login"
	assert result["username"] == "admin"
	assert result["invalid_user"] is True
	assert result["ip"] == "192.168.1.50"
	assert result["port"] == 50122


def test_failed_login_root():
	line = "Oct 11 14:10:05 server sshd[1202]: Failed password for root from 192.168.1.50 port 50123 ssh2"

	result = parse_failed_login(line)

	assert result["event"] == "failed_login"
	assert result["username"] == "root"
	assert result["invalid_user"] is False
	assert result["ip"] == "192.168.1.50"
	assert result["port"] == 50123


def test_accepted_login_returns_none():
	line = "Oct 11 14:10:14 server sshd[1204]: Accepted password for fili from 192.168.1.20 port 54444 ssh2"
	
	result = parse_failed_login(line)

	assert result is None


def test_parse_file():
	result = parse_file("samples/auth.log")

	assert len(result) == 3

	assert result[0]["username"] == "admin"

def test_empty_line():
	line = ""
	assert parse_failed_login(line) is None

def test_malformed_line():
	line = "Corrupted log entry"
	assert parse_failed_login(line) is None

def test_missing_fields():
	line = "Oct 11 14:10:01 server sshd[1201]: Failed password for root"
	assert parse_failed_login(line) is None

def test_invalid_port():
	line = "Oct 11 14:10:01 server sshd[1201]: Failed password for root from 192.168.1.50 port abc ssh2"
	assert parse_failed_login(line) is None

def test_timestamp():
	line = "Oct 11 14:10:01 server sshd[1201]: Failed password for invalid user admin from 192.168.1.50 port 50122 ssh2"
	parse_failed_login(line)
	assert datetime(2000, 10, 11, 14, 10, 1)

def test_invalid_timestamp():
	line = "Oct 45 14:10:01 server sshd[1201]: Failed password for root from 192.168.1.50 port 50122 ssh2"
	assert parse_failed_login(line) is None