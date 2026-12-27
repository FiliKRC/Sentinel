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

def detect_brute_force_window(events, threshold = 5, window_seconds = 60):
    if threshold <= 0 or window_seconds <= 0:
        raise ValueError("Threshold and window seconds must be greater than zero")

    sospetti = {}
    grouped = group_timestamps_by_ip(events)

    for ip, timestamps in grouped.items():
        timestamps.sort()
        left = 0

        for right in range(len(timestamps)):
            while (timestamps[right] - timestamps[left]).total_seconds() > window_seconds:
                left += 1
            count = right - left + 1

            if count >= threshold:
                if ip not in sospetti or count > sospetti[ip]:
                    sospetti[ip] = count

    return sospetti

def main():
    events = parse_file("samples/auth.log")
    risultato = count_failed_logins(events)
    detect = detect_brute_force(events)
    sosp = group_timestamps_by_ip(events)
    window = detect_brute_force_window(events, 2, 3)
    print(risultato)
    print(detect)
    print(sosp)
    print(window)

if __name__ == "__main__":
    main()