from sentinel.detector import count_failed_logins, detect_brute_force
from sentinel.parser import parse_file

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