"""Read status or request a signed reload over loopback. No redirect or proxy support."""
import argparse
import http.client
import json
import os
import sys


def request(path, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", 8788, timeout=8)
    try:
        conn.request(method, path, headers={"Authorization": "Bearer " + token})
        response = conn.getresponse()
        if response.status != 200:
            raise SystemExit(f"{path} returned HTTP {response.status}. Check the service and token.")
        return json.load(response)
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["status", "reload"], default="status", nargs="?")
    args = parser.parse_args()
    token = os.environ.get("SOVEREIGN_ADMIN_TOKEN", "")
    if len(token) < 32 or not token.isascii() or not token.isprintable() or " " in token:
        sys.exit("Set SOVEREIGN_ADMIN_TOKEN to the local service token.")
    try:
        if args.action == "reload":
            print(json.dumps(request("/policy/reload", "POST"), indent=2))
        else:
            print(json.dumps(request("/ledger/summary"), indent=2))
    except (OSError, http.client.HTTPException, ValueError):
        sys.exit("Cannot read a valid response from the local service on port 8788.")
