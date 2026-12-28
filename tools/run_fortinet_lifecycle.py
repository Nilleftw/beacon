"""Refresh public Fortinet lifecycle data in a standalone Compose worker."""

import subprocess
import sys
import time

from beacon.vendor_modules import POLL_SECONDS, projected_enabled

REFRESH_INTERVAL = 24 * 60 * 60
REFRESH_TIMEOUT = 90


def main() -> None:
    while True:
        if not projected_enabled("fortinet"):
            time.sleep(POLL_SECONDS)
            continue
        started = time.monotonic()
        try:
            subprocess.run(
                [sys.executable, "-m", "beacon.refresh_lifecycle"],
                check=True,
                timeout=REFRESH_TIMEOUT,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"Fortinet lifecycle refresh failed ({type(exc).__name__}); retained verified data.",
                  flush=True)
        deadline = started + REFRESH_INTERVAL
        while (remaining := deadline - time.monotonic()) > 0:
            time.sleep(min(POLL_SECONDS, remaining))
            if not projected_enabled("fortinet"):
                break


if __name__ == "__main__":
    main()
