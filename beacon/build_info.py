"""Read the revision baked into the running application artifact."""

import re
import tomllib
from pathlib import Path

BUILD_REVISION = Path(__file__).with_name("_build_revision")
PROJECT_MANIFEST = Path(__file__).resolve().parents[1] / "pyproject.toml"


def running_revision() -> str | None:
    try:
        with BUILD_REVISION.open("rb") as stream:
            value = stream.read(42)
    except OSError:
        return None
    if not re.fullmatch(rb"[0-9a-f]{40}\n?", value):
        return None
    return value.rstrip(b"\n").decode("ascii")


def running_version() -> str | None:
    """Read the application version of this checkout/container, not a remote release tag."""
    try:
        # The deployment artifact includes the manifest even though the application
        # itself runs from source rather than an installed Python distribution.
        with PROJECT_MANIFEST.open("rb") as stream:
            raw = stream.read(65_537)
        if len(raw) > 65_536:
            return None
        project = tomllib.loads(raw.decode("utf-8")).get("project")
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        return None
    if not isinstance(project, dict) or project.get("name") != "beacon":
        return None
    version = project.get("version")
    if not isinstance(version, str) or len(version) > 80:
        return None
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[.+-][0-9A-Za-z]+)*", version):
        return None
    return version
