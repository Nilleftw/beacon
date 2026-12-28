"""Initial PAN-OS matrix subset for disposable CVE List installations."""

revision = "0109_pan_models"
down_revision = "0108_cvelist_experiment_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The independent catalog worker seeds verified models after opt-in.
    # Previous disposable installations may already have the original five
    # provisional rows; never delete existing model identities during upgrade.
    pass



def downgrade() -> None:
    raise RuntimeError("The CVE List lab is disposable. Use a fresh database.")
