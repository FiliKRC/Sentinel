from sentinel.parser import parse_file

def count_failed_logins(events):
    risultato = {}

    for event in events:
        ip = event["ip"]

        if ip in risultato:
            risultato[ip] += 1
        else:
            risultato[ip] = 1

    return risultato

def detect_brute_force(events, threshold=5):
    sospetti = {}
    risultato = count_failed_logins(events)

    for ip, count in risultato.items():
        if count >= threshold:
            sospetti[ip] = count

    return sospetti

def group_timestamps_by_ip(events):
    log_sosp = {}

    for event in events:
        ip = event["ip"]
        timestamp = event["timestamp"]

        if ip not in log_sosp:
            log_sosp[ip] = []
        
        log_sosp[ip].append(timestamp)

    return log_sosp

def main():
    events = parse_file("samples/auth.log")
    risultato = count_failed_logins(events)
    detect = detect_brute_force(events)
    sosp = group_timestamps_by_ip(events)
    print(risultato)
    print(detect)
    print(sosp)

if __name__ == "__main__":
    main()