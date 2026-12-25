# ruff: noqa: E501
"""Bound the recipient's notification history to the most recent 90 days."""

from alembic import op

revision = "0097_assignment_history"
down_revision = "0096_assignment_notices"
branch_labels = None
depends_on = None

DDL = """
CREATE INDEX ix_assignment_notice_expiry ON public.assignment_notices(created_at,id);
CREATE INDEX ix_assignment_notice_unread ON public.assignment_notices(person,directory,registration,created_at DESC,id)
  WHERE read_at IS NULL;

CREATE FUNCTION public.assignment_notice_history(
 p_person uuid,p_directory uuid,p_registration uuid,p_unread boolean,p_limit integer,p_offset integer)
RETURNS TABLE(id uuid,tenant_id uuid,asset_id uuid,vendor text,advisory text,revision integer,
  created_at timestamptz,read_at timestamptz,superseded boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT n.id,n.tenant_id,n.asset_id,n.vendor::text,n.advisory::text,n.revision,
  n.created_at,n.read_at,n.superseded
 FROM public.assignment_notices n
 WHERE n.person=p_person AND n.directory=p_directory AND n.registration=p_registration
  AND n.created_at>=statement_timestamp()-interval '90 days'
  AND (NOT p_unread OR n.read_at IS NULL)
 ORDER BY n.created_at DESC,n.id
 LIMIT least(greatest(p_limit,1),100) OFFSET greatest(p_offset,0)
$$;
CREATE FUNCTION public.assignment_notice_counts(p_person uuid,p_directory uuid,p_registration uuid)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT jsonb_build_object('total',count(*),'unread',count(*) FILTER(WHERE n.read_at IS NULL))
 FROM public.assignment_notices n
 WHERE n.person=p_person AND n.directory=p_directory AND n.registration=p_registration
   AND n.created_at>=statement_timestamp()-interval '90 days'
$$;
CREATE OR REPLACE FUNCTION public.assignment_notice_unread(p_person uuid,p_directory uuid,p_registration uuid)
RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT count(*) FROM public.assignment_notices n
 WHERE n.person=p_person AND n.directory=p_directory AND n.registration=p_registration AND n.read_at IS NULL
  AND n.created_at>=statement_timestamp()-interval '90 days'
$$;
CREATE OR REPLACE FUNCTION public.list_assignment_notices(p_person uuid,p_directory uuid,p_registration uuid)
RETURNS TABLE(id uuid,tenant_id uuid,asset_id uuid,vendor text,advisory text,revision integer,
  created_at timestamptz,read_at timestamptz,superseded boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT * FROM public.assignment_notice_history(p_person,p_directory,p_registration,false,50,0)
$$;
CREATE OR REPLACE FUNCTION public.read_assignment_notices(p_person uuid,p_directory uuid,p_registration uuid,p_notice uuid)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 UPDATE public.assignment_notices SET read_at=clock_timestamp()
 WHERE person=p_person AND directory=p_directory AND registration=p_registration AND read_at IS NULL
  AND (p_notice IS NULL OR id=p_notice) AND created_at>=statement_timestamp()-interval '90 days'
$$;

-- Expired notifications cannot create new email: the sender already expires
-- pending rows after one hour. Retain any still-leased delivery until its lease
-- ends. Neither assignment event history nor audit records are touched.
CREATE FUNCTION public.prune_assignment_notices()
RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH expired AS (
  SELECT id FROM public.assignment_notices
  WHERE created_at<statement_timestamp()-interval '90 days'
   AND (mail_status<>'RUNNING' OR lease_until<=statement_timestamp())
  ORDER BY created_at,id LIMIT 500 FOR UPDATE SKIP LOCKED
 ), removed AS (
  DELETE FROM public.assignment_notices n USING expired e WHERE n.id=e.id RETURNING n.id
 ) SELECT count(*) FROM removed
$$;
REVOKE ALL ON FUNCTION public.assignment_notice_history(uuid,uuid,uuid,boolean,integer,integer),
 public.assignment_notice_counts(uuid,uuid,uuid),public.prune_assignment_notices() FROM PUBLIC;
"""


def upgrade() -> None:
    op.execute(DDL)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
