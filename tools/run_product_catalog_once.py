"""Run a bounded product catalog refresh in an isolated child process."""
import sys
from pathlib import Path

from fortiwatch.product_releases import refresh

if __name__ == "__main__":
    refresh(sys.argv[1], Path(sys.argv[2]))
