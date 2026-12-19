import argparse
from sentinel.parser import parse_file
from sentinel.detector import count_failed_logins, detect_brute_force

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("path")
    parser.add_argument("--threshold", type=int, default=5)

    args = parser.parse_args()

    events = parse_file(args.path)
    risultato = count_failed_logins(events)
    sospetti = detect_brute_force(events, args.threshold)

    print("=== SENTINEL SECURITY REPORT ===\n")
    print(f"File: {args.path}")
    print(f"Failed logins: {len(events)}")
    print(f"Unique IP addresses: {len(risultato)}")
    print(f"Detection threshold: {args.threshold}")
    
    print("Suspicious IP addresses:\n")
    for ip, value in sospetti.items():
        print(f"{ip} - {value} failed logins")

if __name__ == "__main__":
    main()