#!/usr/bin/env python3
"""
Live MIoT property watcher for MOVA Stellar X10 Plus (mova.airp.ap2508).

Polls siid=1 (piid 1..15) and siid=2 (piid 1..15) every 2 seconds and prints
any property that changes. Toggle settings in the MOVAhome app (power, modes,
fan speed, display, sound, child lock, timer, etc.) to immediately see which
(siid, piid) and values correspond to each control!
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import time
from datetime import datetime
from typing import Any, Dict, List, Tuple

from discover import MovaCloudClient


def fetch_snapshot(
    client: MovaCloudClient,
    did: str,
    bind_domain: str | None,
    siids: List[int],
    piid_max: int,
    batch_size: int = 10,
) -> Dict[Tuple[int, int], Any]:
    queries = [{"did": str(did), "siid": s, "piid": p} for s in siids for p in range(1, piid_max + 1)]
    values: Dict[Tuple[int, int], Any] = {}
    for i in range(0, len(queries), batch_size):
        resp = client.send_miot(did, bind_domain, "get_properties", queries[i : i + batch_size], timeout=10.0)
        res = resp.get("data", {}).get("result") if isinstance(resp, dict) and isinstance(resp.get("data"), dict) else None
        if isinstance(res, list):
            for item in res:
                if isinstance(item, dict) and "siid" in item and "piid" in item and "value" in item:
                    values[(item["siid"], item["piid"])] = item["value"]
    return values


def main() -> int:
    parser = argparse.ArgumentParser(description="Watch MOVA Stellar X10 Plus MIoT properties in real time.")
    parser.add_argument("--username", "-u", help="MOVAhome email or phone number")
    parser.add_argument("--country", "-c", default="eu", help="Cloud region (default: eu)")
    parser.add_argument("--interval", type=float, default=0.5, help="Delay between polls in seconds (default: 0.5)")
    parser.add_argument("--piid-max", type=int, default=12, help="Max piid per siid (default: 12)")
    parser.add_argument("--batch-size", type=int, default=5, help="Properties per request (default: 5)")
    parser.add_argument("--siids", default="1,2", help="Comma-separated siids to watch (default: 1,2)")
    args = parser.parse_args()

    username = args.username or input("MOVAhome email/username: ").strip()
    password = getpass.getpass("MOVAhome password: ")
    siids = [int(x.strip()) for x in args.siids.split(",") if x.strip()]

    client = MovaCloudClient(username, password, country=args.country, account_type="mova")
    try:
        print(f"Logging into MOVA cloud ({args.country})...")
        if not client.login():
            return 1

        devices = client.get_devices()
        target = next((d for d in devices if ".airp." in str(d.get("model", ""))), None)
        if not target:
            print("No MOVA air purifier found.")
            return 1

        did = str(target["did"])
        bind_domain = target.get("bindDomain")
        print(f"Watching {target.get('deviceInfo', {}).get('displayName')} ({target.get('model')})...")

        t0 = time.monotonic()
        prev = fetch_snapshot(client, did, bind_domain, siids, args.piid_max, batch_size=args.batch_size)
        dt = time.monotonic() - t0
        print(f"\nInitial non-zero values (fetched in {dt:.2f}s):")
        for (s, p), v in sorted(prev.items()):
            if v != 0:
                print(f"  siid={s}, piid={p:2d} -> {v!r}")

        print("\nNow toggle controls in the MOVAhome app (Ctrl+C to stop)...")
        print("Try: Power, Modes, Fan speed (min/mid/max), Display/Light, Child Lock, Sound, Timer.\n")

        poll_num = 0
        while True:
            time.sleep(args.interval)
            poll_num += 1
            t0 = time.monotonic()
            curr = fetch_snapshot(client, did, bind_domain, siids, args.piid_max, batch_size=args.batch_size)
            dt = time.monotonic() - t0
            changes = []
            for key, new_val in sorted(curr.items()):
                old_val = prev.get(key)
                if new_val != old_val:
                    changes.append((key, old_val, new_val))
            if changes:
                ts = datetime.now().strftime("%H:%M:%S")
                sys.stdout.write("\r" + " " * 50 + "\r")
                for (s, p), old_val, new_val in changes:
                    print(f"[{ts}] siid={s}, piid={p:2d}: {old_val!r} -> {new_val!r}")
                sys.stdout.flush()
                prev = curr
            else:
                sys.stdout.write(f"\r  (poll #{poll_num}, {dt:.2f}s - waiting for changes...)")
                sys.stdout.flush()
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
