"""Expose only bounded public rating and current KEV evidence in the existing personal digest claim."""

from alembic import op

revision = "0100_personal_ratings"
down_revision = "0099_backup_audit"
branch_labels = None
depends_on = None

# Keep the deployed claim's SECURITY DEFINER, search_path, permissions, consent,
# evidence validation, retry and recipient gates unchanged. Extend its existing
# JSON projection; old queued jobs without mail fields remain unscored.
_OLD = "'assessed_at',j.created_at)"
_NEW = """'assessed_at',j.created_at,
          'severity',(SELECT CASE max(CASE i->>'mail_severity'
            WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2
            WHEN 'LOW' THEN 1 WHEN 'NONE' THEN 0 END)
            WHEN 4 THEN 'Critical' WHEN 3 THEN 'High' WHEN 2 THEN 'Medium'
            WHEN 1 THEN 'Low' WHEN 0 THEN 'None' ELSE 'Unscored' END
            FROM jsonb_array_elements(j.evidence) g
            CROSS JOIN LATERAL jsonb_array_elements(g->'items') i),
          'cvss_base_score',(SELECT CASE
            WHEN count(DISTINCT i->>'mail_severity')=1
              AND count(DISTINCT i->>'mail_score')=1
              AND bool_and(CASE WHEN jsonb_typeof(i->'mail_score')='number'
                AND i->>'mail_severity' IN ('CRITICAL','HIGH','MEDIUM','LOW','NONE')
                THEN (i->>'mail_score')::numeric BETWEEN 0 AND 10 ELSE false END)
            THEN min(CASE WHEN jsonb_typeof(i->'mail_score')='number'
              THEN (i->>'mail_score')::numeric END) END
            FROM jsonb_array_elements(j.evidence) g
            CROSS JOIN LATERAL jsonb_array_elements(g->'items') i),
          'title',(SELECT CASE WHEN count(DISTINCT i->>'mail_title')=1
            THEN min(i->>'mail_title') END
            FROM jsonb_array_elements(j.evidence) g
            CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
            WHERE length(i->>'mail_title') BETWEEN 1 AND 240),
          'products',COALESCE((SELECT jsonb_agg(p.product ORDER BY p.product) FROM (
            SELECT DISTINCT i->>'mail_product' AS product
            FROM jsonb_array_elements(j.evidence) g
            CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
            WHERE length(i->>'mail_product') BETWEEN 1 AND 80
            ORDER BY product LIMIT 25) p), '[]'::jsonb),
          'source_context',COALESCE((SELECT jsonb_agg(jsonb_build_object(
            'cve',p.cve,'description',p.description) ORDER BY p.cve) FROM (
            SELECT m->>'cve' AS cve,min(m->>'description') AS description
            FROM jsonb_array_elements(j.evidence) g
            CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
            CROSS JOIN LATERAL jsonb_array_elements(COALESCE(i->'mail_context','[]'::jsonb)) m
            WHERE m->>'cve'=ANY(j.cves) AND length(m->>'description') BETWEEN 3 AND 240
            GROUP BY m->>'cve' HAVING count(DISTINCT m->>'description')=1
            ORDER BY cve LIMIT 2) p), '[]'::jsonb),
          'kev_cves',COALESCE((SELECT jsonb_agg(k.cve ORDER BY k.cve)
            FROM public.kev_entries k WHERE k.cve=ANY(j.cves)
            AND k.snapshot_sha256=(SELECT s.sha256 FROM public.kev_snapshots s
              ORDER BY s.released_at DESC,s.imported_at DESC,s.sha256 DESC LIMIT 1)), '[]'::jsonb))"""


def _replace(before: str, after: str) -> None:
    op.execute(f"""
    DO $mail_rating$
    DECLARE definition text;
    BEGIN
      SELECT pg_get_functiondef('public.claim_personal_advisory(text)'::regprocedure)
        INTO definition;
      IF definition IS NULL OR
         (length(definition)-length(replace(definition,$before${before}$before$,'')))<>length($before${before}$before$)
      THEN RAISE EXCEPTION 'Unexpected personal advisory claim definition'; END IF;
      EXECUTE replace(definition,$before${before}$before$,$after${after}$after$);
    END
    $mail_rating$;
    """)


def upgrade() -> None:
    _replace(_OLD, _NEW)


def downgrade() -> None:
    _replace(_NEW, _OLD)
