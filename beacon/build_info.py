"""Read the revision baked into the running application artifact."""

import re
from pathlib import Path

BUILD_REVISION = Path(__file__).with_name("_build_revision")


def running_revision() -> str | None:
    try:
        with BUILD_REVISION.open("rb") as stream:
            value = stream.read(42)
    except OSError:
        return None
    if not re.fullmatch(rb"[0-9a-f]{40}\n?", value):
        return None
    return value.rstrip(b"\n").decode("ascii")
