"""Refresh public Fortinet lifecycle data in a standalone Compose worker."""

import subprocess
import sys
import time

REFRESH_INTERVAL = 24 * 60 * 60
REFRESH_TIMEOUT = 90


def main() -> None:
    while True:
        started = time.monotonic()
        try:
            subprocess.run(
                [sys.executable, "-m", "fortiwatch.refresh_lifecycle"],
                check=True,
                timeout=REFRESH_TIMEOUT,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"Fortinet lifecycle refresh failed ({type(exc).__name__}); retained verified data.",
                  flush=True)
        time.sleep(max(0, REFRESH_INTERVAL - (time.monotonic() - started)))


if __name__ == "__main__":
    main()
