import argparse
from sentinel.parser import parse_file
from sentinel.detector import count_failed_logins, detect_brute_force_window
import sys

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("path")
    parser.add_argument("--threshold", type = int, default = 5)
    parser.add_argument("--window", type = int, default = 60)

    args = parser.parse_args()

    if args.threshold <= 0 or args.window <= 0:
        parser.error("Threshold and window seconds must be greater than zero")

    try:
        events = parse_file(args.path)
    except FileNotFoundError:
        print(f"Error: log file not found: {args.path}", file = sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(f"Error: permission denied: {args.path}", file = sys.stderr)
        sys.exit(1)

    risultato = count_failed_logins(events)
    sospetti = detect_brute_force_window(events, args.threshold, args.window)

    print("=== SENTINEL SECURITY REPORT ===\n")
    print(f"File: {args.path}")
    print(f"Failed logins: {len(events)}")
    print(f"Unique IP addresses: {len(risultato)}")
    print(f"Detection threshold: {args.threshold}")
    print(f"Detection window seconds: {args.window}")
    
    print("\nSuspicious IP addresses:")

    if not sospetti:
        print("No suspicious IP addresses detected")
    else:
        for ip, value in sospetti.items():
            print(f"{ip} - {value} failed logins within {args.window}s")

if __name__ == "__main__":
    main()