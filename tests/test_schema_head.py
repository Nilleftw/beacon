"""Keep schema checks aligned with the actual Alembic migration head."""

from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

from beacon.production_guard import EXPECTED_MIGRATION
from tools.online_backup import SCHEMA


def test_production_and_backup_schema_match_alembic_head():
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "migrations"))
    assert ScriptDirectory.from_config(config).get_current_head() == EXPECTED_MIGRATION == SCHEMA
