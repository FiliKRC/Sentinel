from sentinel.detector import count_failed_logins, detect_brute_force, detect_brute_force_window
from sentinel.parser import parse_file
from datetime import datetime
import pytest

def test_count_failed_logins():
    events = parse_file("samples/auth.log")
    risultato = count_failed_logins(events)

    assert risultato == {"192.168.1.50": 2, "10.0.0.8": 1}

def test_detect_brute_force():
    events = parse_file("samples/auth.log")
    risultato = detect_brute_force(events, 2)

    assert risultato == {"192.168.1.50": 2}

def test_no_brute_force():
    events = parse_file("samples/auth.log")
    risultato = detect_brute_force(events)
    
    assert risultato == {}

def test_brute_force_window1():
    events = parse_file("samples/auth.log")
    risultato = detect_brute_force_window(events, 2, 60)

    assert risultato == {"192.168.1.50": 2}

def test_brute_force_window2():
    events = parse_file("samples/auth.log")
    risultato = detect_brute_force_window(events, 2, 3)

    assert risultato == {}

def test_brute_force_window3():
    events = parse_file("samples/auth.log")
    risultato = detect_brute_force_window(events, 2, 4)

    assert risultato == {"192.168.1.50": 2}

def test_brute_force_window4():
    events = parse_file("samples/auth.log")
    risultato = detect_brute_force_window(events, 3, 60)

    assert risultato == {}

def test_window_multiple_clusters():
    events = [
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 0, 0)},
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 0, 10)},
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 0, 20)},
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 2, 0)},
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 2, 10)}
    ]

    risultato = detect_brute_force_window(events, 2, 60)

    assert risultato == {"192.168.1.50": 3}

def test_window_unsorted():
    events = [
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 0, 20)},
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 0, 0)},
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 0, 10)},
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 2, 0)},
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 2, 10)}
    ]
    
    risultato = detect_brute_force_window(events, 2, 60)

    assert risultato == {"192.168.1.50": 3}

def test_window_empty():
    events = []
    risultato = detect_brute_force_window(events, 2, 60)

    assert risultato == {}

def test_window_multiple_ips():
    events = [
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 0, 20)},
        {"ip": "192.168.1.60", "timestamp": datetime(2000, 10, 11, 14, 0, 10)},
        {"ip": "192.168.1.60", "timestamp": datetime(2000, 10, 11, 14, 0, 20)},
        {"ip": "192.168.1.60", "timestamp": datetime(2000, 10, 11, 14, 1, 0)},
        {"ip": "192.168.1.50", "timestamp": datetime(2000, 10, 11, 14, 1, 10)}
    ]

    risultato = detect_brute_force_window(events, 2, 60)

    assert risultato == {"192.168.1.50": 2, "192.168.1.60": 3}

def test_window_invalid_threshold1():
    events = parse_file("samples/auth.log")

    with pytest.raises(ValueError):
        detect_brute_force_window(events, 0, 60)

def test_window_invalid_threshold2():
    events = parse_file("samples/auth.log")

    with pytest.raises(ValueError):
        detect_brute_force_window(events, -5, 60)

def test_window_invalid_duration1():
    events = parse_file("samples/auth.log")

    with pytest.raises(ValueError):
        detect_brute_force_window(events, 5, 0)

def test_window_invalid_duration2():
    events = parse_file("samples/auth.log")

    with pytest.raises(ValueError):
        detect_brute_force_window(events, 5, -60)