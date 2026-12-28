"""Public archive download status and per-vendor verified replay cursors."""

from alembic import op

revision = "0115_automatic_cve_archive"
down_revision = "0114_native_vendor_modules"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE cve_selection
            ADD COLUMN archive_baseline_sha256 text,
            ADD COLUMN archive_delta_sha256 text,
            ADD COLUMN archive_cutoff_year integer,
            ADD COLUMN archive_current_ids jsonb NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN archive_baseline_failures integer,
            ADD COLUMN archive_delta_failures integer;
        CREATE TABLE cve_archive_download (
            singleton boolean PRIMARY KEY CHECK (singleton),
            state text NOT NULL CHECK (state IN ('idle','paused','syncing','success','failed')),
            checked_at timestamptz,
            last_success_at timestamptz,
            release_tag text,
            published_at timestamptz,
            baseline_sha256 text,
            delta_sha256 text
        );
        INSERT INTO cve_archive_download(singleton,state) VALUES (true,'idle');
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
