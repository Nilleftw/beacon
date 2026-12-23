"""Opt-in bounded probes of fixed official URLs; no crawling or redirects.

Run from the workspace with `make smoke`. No customer data or credentials.
Status 200 means transport success only, never a complete advisory import.
"""

import hashlib
import json
import socket
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime

URLS = (
    "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
    "https://fortiguard.fortinet.com/psirt",
    "https://www.fortiguard.com/psirt",
    "https://fortiguard.fortinet.com/psirt/FG-IR-24-535",
    "https://fortiguard.fortinet.com/psirt/FG-IR-22-230",
    "https://fortiguard.fortinet.com/psirt/FG-IR-24-423",
)
LIMIT = 1_000_000


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main() -> int:
    opener = urllib.request.build_opener(NoRedirect)
    failures = 0
    for url in URLS:
        result = {"url": url, "observed_at": datetime.now(UTC).isoformat()}
        try:
            deadline = time.monotonic() + 8
            request = urllib.request.Request(url, headers={"User-Agent": "Beacon-P0-source-probe"})
            with opener.open(request, timeout=4) as response:
                body = bytearray()
                while True:
                    if time.monotonic() > deadline:
                        raise TimeoutError("total deadline exceeded")
                    chunk = response.read(65536)
                    body.extend(chunk)
                    if len(body) > LIMIT:
                        raise ValueError("body limit exceeded")
                    if not chunk:
                        break
                result.update(
                    status=response.status, bytes=len(body), sha256=hashlib.sha256(body).hexdigest()
                )
        except urllib.error.HTTPError as exc:
            result.update(status=exc.code, error="HTTP_ERROR_OR_REJECTED_REDIRECT")
            failures += 1
        except urllib.error.URLError as exc:
            reason = "DNS_FAILURE" if isinstance(exc.reason, socket.gaierror) else "TRANSPORT_ERROR"
            result.update(error=reason)
            failures += 1
        except (OSError, ValueError) as exc:
            result.update(error=type(exc).__name__)
            failures += 1
        print(json.dumps(result, sort_keys=True))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
