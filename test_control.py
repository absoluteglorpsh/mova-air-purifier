#!/usr/bin/env python3
"""
Quick CLI to verify set_properties commands on MOVA Stellar X10 Plus.

Examples:
  python3 test_control.py --country eu --siid 1 --piid 8 --value 0   # Display OFF
  python3 test_control.py --country eu --siid 1 --piid 8 --value 1   # Display ON
  python3 test_control.py --country eu --siid 1 --piid 4 --value 2   # Medium speed
  python3 test_control.py --country eu --siid 1 --piid 1 --value 0   # Power OFF
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys

from discover import MovaCloudClient


def main() -> int:
    parser = argparse.ArgumentParser(description="Test sending set_properties to MOVA Stellar X10 Plus.")
    parser.add_argument("--username", "-u", help="MOVAhome email or phone number")
    parser.add_argument("--country", "-c", default="eu", help="Cloud region (default: eu)")
    parser.add_argument("--siid", type=int, required=True, help="Service ID (e.g. 1)")
    parser.add_argument("--piid", type=int, required=True, help="Property ID (e.g. 1=power, 4=speed, 8=display)")
    parser.add_argument("--value", type=int, required=True, help="Integer value to set")
    args = parser.parse_args()

    username = args.username or input("MOVAhome email/username: ").strip()
    password = getpass.getpass("MOVAhome password: ")

    client = MovaCloudClient(username, password, country=args.country, account_type="mova")
    try:
        if not client.login():
            return 1

        devices = client.get_devices()
        target = next((d for d in devices if ".airp." in str(d.get("model", ""))), None)
        if not target:
            print("No MOVA air purifier found.", file=sys.stderr)
            return 1

        did = str(target["did"])
        bind_domain = target.get("bindDomain")
        params = [{"did": did, "siid": args.siid, "piid": args.piid, "value": args.value}]
        print(f"Sending set_properties siid={args.siid} piid={args.piid} value={args.value}...")
        resp = client.send_miot(did, bind_domain, "set_properties", params)
        print("Response:", json.dumps(resp, indent=2, ensure_ascii=False))
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
