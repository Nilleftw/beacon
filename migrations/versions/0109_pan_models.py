"""Initial PAN-OS matrix subset for disposable CVE List installations."""
from alembic import op

revision = "0109_pan_models"
down_revision = "0108_cvelist_experiment_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        WITH models AS (
            INSERT INTO device_models (vendor, family, id, name, inventory_only)
            SELECT 'palo_alto', 'PAN-OS', gen_random_uuid(), model, false
            FROM unnest(ARRAY['PA-220','PA-220R','PA-440','PA-450','PA-460']) AS model
            ON CONFLICT DO NOTHING
            RETURNING vendor, family, id, name
        )
        INSERT INTO device_model_names (vendor, family, model_id, name, inventory_only)
        SELECT vendor, family, id, name, false FROM models
    """)


def downgrade() -> None:
    raise RuntimeError("The CVE List lab is disposable. Use a fresh database.")
