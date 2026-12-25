"""Reindex byte-exact reviewed Cisco ISE and AireOS evidence already imported."""

import hashlib

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import insert

from fortiwatch.cisco_product_scope import derive_cisco_scope
from fortiwatch.db import AdvisoryProductScope

revision = "0085_cisco_family_scope"
down_revision = "0083_windows"
branch_labels = None
depends_on = None

# Stable migration inputs: keep this list revision-specific rather than scanning
# or overwriting all historical product scope rows during an upgrade.
_REVIEWS = (
    ("cisco-sa-ise-file-upload-qksX6C8g", "b9599e03a14b86a48bf59a28d90227af8f7de28a9cde0679a6212a1082ab5b7f"),
    ("cisco-sa-ise-auth-bypass-mVfKVQAU", "5e708bccb4283a4fcf3680785de9c0c15ce8c838c99f61392ecaa0d91879ea14"),
    ("cisco-sa-ise-unauth-rce-ZAd2GnJ6", "b0e80814efb72f2e07699d835fb208c1a7a65b133cfd97ad653a74a231d4b732"),
    ("cisco-sa-ise-multi-3VpsXOxO", "f52c7923582f9c62cce555d4901bb2f6fc5006a48e0ccc2b9474a58d6ebffaef"),
    ("cisco-sa-ise-xss-9TDh2kx", "d2a95b4af7f9abd8f14f73700f03ac080244d0710fbb8070ff7feb7877518e58"),
    ("cisco-sa-ise-xss-Uz9VWRQ", "25c0b22d5b872b2e9a1f1d345f844ab950ba029c315a9deab13d172698136cc1"),
    ("cisco-sa-sisf-dos-ZGwt4DdY", "39c74e9710ae5b7cd354eefa5ac0b3e5ee091631b674c90298888c5244673874"),
    ("cisco-sa-wlc-auth-bypass-JRNhV4fF", "59d80bdfaf635f2ee2c594b3b388ce0bf56979669ac66b5baf9efeb51214bb30"),
    ("cisco-sa-cbw-dos-YSmbUqX3", "429e71dd3a51876640fea1774be2899d81e6561a7145ab7bed8fa03d37edd004"),
)


def upgrade() -> None:
    conn = op.get_bind()
    query = sa.text("""
        SELECT raw_evidence FROM advisory_revisions
        WHERE vendor = 'cisco' AND vendor_advisory_id = :advisory AND content_sha256 = :digest
    """)
    for advisory, digest in _REVIEWS:
        raw = conn.scalar(query, {"advisory": advisory, "digest": digest})
        if raw is None or hashlib.sha256(raw).hexdigest() != digest:
            continue
        products = derive_cisco_scope(advisory, raw)
        if products:
            conn.execute(insert(AdvisoryProductScope).values(
                vendor="cisco", vendor_advisory_id=advisory, revision_sha256=digest,
                products=products, review_reason=None,
            ).on_conflict_do_nothing())


def downgrade() -> None:
    # Retain derived evidence and existing work history, as in migration 0064.
    pass
