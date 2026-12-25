# ruff: noqa: E501
"""Private assignment inbox and opt-in durable email notices."""

from alembic import op

revision = "0096_assignment_notices"
down_revision = "0095_entra_graph_config"
branch_labels = None
depends_on = None

DDL = r"""
CREATE TABLE public.assignment_notice_preferences (
  person uuid NOT NULL, directory uuid NOT NULL, registration uuid NOT NULL, enabled boolean NOT NULL DEFAULT false,
  verified_at timestamptz, PRIMARY KEY(person,directory,registration)
);
CREATE TABLE public.assignment_notices (
  id uuid PRIMARY KEY, person uuid NOT NULL, directory uuid NOT NULL, registration uuid NOT NULL,
  tenant_id uuid NOT NULL, asset_id uuid NOT NULL, vendor varchar(40) NOT NULL,
  advisory varchar(64) NOT NULL, revision integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), read_at timestamptz,
  superseded boolean NOT NULL DEFAULT false,
  mail_status text NOT NULL CHECK(mail_status IN ('OFF','PENDING','RUNNING','ACCEPTED','FAILED','UNCERTAIN','CANCELLED')),
  batch_id uuid, lease_until timestamptz, verified_at timestamptz
);
CREATE INDEX ix_assignment_notice_person ON public.assignment_notices(person,directory,registration,created_at DESC,id);
CREATE INDEX ix_assignment_notice_pending ON public.assignment_notices(created_at) WHERE mail_status='PENDING';
CREATE INDEX ix_assignment_notice_finding ON public.assignment_notices(tenant_id,asset_id,vendor,advisory);
REVOKE ALL ON public.assignment_notices,public.assignment_notice_preferences FROM PUBLIC;

-- The pinned registration proves prior verified sign-in; last_verified_role is cached
-- workflow eligibility, NOT a current-access grant. No Graph or mail opt-in needed.
CREATE FUNCTION public.known_entra_assignment_targets(p_directory uuid,p_activation uuid)
RETURNS TABLE(person uuid,display_name text,account_handle text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  PERFORM set_config('fortiwatch.entra_profile_tenant_id',p_directory::text,true);
  RETURN QUERY SELECT p.principal_id,p.display_name::text,p.account_handle::text
    FROM public.entra_assignment_profiles p JOIN public.entra_advisory_accounts a
    ON a.directory=p.entra_tenant_id AND a.object_id=p.principal_id
    WHERE a.directory=p_directory AND a.activation=p_activation AND a.eligible
      AND p.last_verified_role IN ('admin','analyst')
      AND NOT EXISTS(SELECT 1 FROM public.managed_local_accounts m WHERE m.principal_id=p.principal_id)
      AND NOT EXISTS(SELECT 1 FROM public.bootstrap_local_credential b WHERE b.principal_id=p.principal_id)
    ORDER BY p.display_name,p.principal_id LIMIT 500;
END $$;

-- Existing local recovery address or already verified Microsoft mailbox only.
-- Entra recipient() includes short-lived Graph proof for the current registration.
CREATE FUNCTION public.assignment_notice_mailbox(p_person uuid,p_directory uuid,p_registration uuid)
RETURNS TABLE(address text,verified_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  SELECT r.address,r.verified_at FROM public.local_advisory_recipient(p_person) r
    WHERE p_directory='00000000-0000-0000-0000-000000000000'::uuid
  UNION ALL
  SELECT r.address,r.verified_at FROM public.entra_advisory_accounts a
    JOIN LATERAL public.personal_advisory_recipient(a.recipient) r ON true
    WHERE a.object_id=p_person AND a.directory=p_directory AND a.activation=p_registration AND public.entra_advisory_live(a)
$$;
CREATE FUNCTION public.assignment_notice_preference(p_person uuid,p_directory uuid,p_registration uuid)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  SELECT jsonb_build_object('available',r.address IS NOT NULL,
    'enabled',COALESCE(p.enabled,false))
  FROM (SELECT p_person AS person,p_directory AS directory,p_registration AS registration) t
  LEFT JOIN public.assignment_notice_preferences p USING(person,directory,registration)
  LEFT JOIN LATERAL public.assignment_notice_mailbox(t.person,t.directory,t.registration) r ON true
$$;
CREATE FUNCTION public.set_assignment_notice_preference(p_person uuid,p_directory uuid,p_registration uuid,p_enabled boolean)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz;
BEGIN
  IF p_enabled THEN
    SELECT verified_at INTO stamp FROM public.assignment_notice_mailbox(p_person,p_directory,p_registration);
    IF stamp IS NULL THEN RETURN false; END IF;
  END IF;
  INSERT INTO public.assignment_notice_preferences AS p VALUES(p_person,p_directory,p_registration,p_enabled,stamp)
  ON CONFLICT(person,directory,registration) DO UPDATE SET enabled=excluded.enabled,verified_at=excluded.verified_at;
  IF NOT p_enabled THEN
    UPDATE public.assignment_notices SET mail_status='CANCELLED'
      WHERE person=p_person AND directory=p_directory AND registration=p_registration AND mail_status='PENDING';
  END IF;
  RETURN true;
END $$;

-- Invoked in the same transaction as the existing append-only assignment event.
-- No notice for self-claims, removals or unchanged assignments.
CREATE FUNCTION public.record_assignment_notice(p_tenant uuid,p_event uuid,p_directory uuid,p_registration uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE e public.finding_assignment_events%ROWTYPE;
DECLARE stamp timestamptz;
BEGIN
  IF p_tenant IS DISTINCT FROM nullif(current_setting('fortiwatch.tenant_id',true),'')::uuid THEN
    RAISE EXCEPTION 'Invalid assignment scope';
  END IF;
  SELECT * INTO STRICT e FROM public.finding_assignment_events WHERE tenant_id=p_tenant AND id=p_event;
  UPDATE public.assignment_notices SET superseded=true,
    mail_status=CASE WHEN mail_status='PENDING' THEN 'CANCELLED' ELSE mail_status END
    WHERE tenant_id=p_tenant AND asset_id=e.asset_id AND vendor=e.vendor AND advisory=e.vendor_advisory_id
      AND revision<e.revision AND NOT superseded;
  IF e.assignee_id IS NULL OR e.assignee_id=e.actor_id THEN RETURN; END IF;
  SELECT verified_at INTO stamp FROM public.assignment_notice_preferences
    WHERE person=e.assignee_id AND directory=p_directory AND registration=p_registration AND enabled;
  INSERT INTO public.assignment_notices(
    id,person,directory,registration,tenant_id,asset_id,vendor,advisory,revision,mail_status,verified_at)
  VALUES(e.id,e.assignee_id,p_directory,p_registration,p_tenant,e.asset_id,e.vendor,e.vendor_advisory_id,e.revision,
    CASE WHEN stamp IS NULL THEN 'OFF' ELSE 'PENDING' END,stamp) ON CONFLICT(id) DO NOTHING;
END $$;

CREATE FUNCTION public.list_assignment_notices(p_person uuid,p_directory uuid,p_registration uuid)
RETURNS TABLE(id uuid,tenant_id uuid,asset_id uuid,vendor text,advisory text,revision integer,
  created_at timestamptz,read_at timestamptz,superseded boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  SELECT n.id,n.tenant_id,n.asset_id,n.vendor::text,n.advisory::text,n.revision,
    n.created_at,n.read_at,n.superseded
  FROM public.assignment_notices n WHERE n.person=p_person AND n.directory=p_directory AND n.registration=p_registration
  ORDER BY (n.read_at IS NOT NULL),n.created_at DESC,n.id LIMIT 50
$$;
CREATE FUNCTION public.assignment_notice_unread(p_person uuid,p_directory uuid,p_registration uuid)
RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  SELECT count(*) FROM public.assignment_notices WHERE person=p_person AND directory=p_directory AND registration=p_registration AND read_at IS NULL
$$;
CREATE FUNCTION public.read_assignment_notices(p_person uuid,p_directory uuid,p_registration uuid,p_notice uuid)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  UPDATE public.assignment_notices SET read_at=clock_timestamp()
  WHERE person=p_person AND directory=p_directory AND registration=p_registration AND read_at IS NULL AND (p_notice IS NULL OR id=p_notice)
$$;

-- Deliver a bounded generic digest for one recipient. Never store an address in
-- the queue, replay an ambiguous lease, or send old jobs after preference changes.
CREATE FUNCTION public.claim_assignment_notice_mail()
RETURNS TABLE(batch uuid,address text,is_entra boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE target public.assignment_notices%ROWTYPE;
DECLARE selected_address text;
DECLARE job uuid;
BEGIN
  UPDATE public.assignment_notices SET mail_status='UNCERTAIN',lease_until=NULL
    WHERE mail_status='RUNNING' AND lease_until<=clock_timestamp();
  UPDATE public.assignment_notices n SET mail_status='CANCELLED' WHERE mail_status='PENDING'
    AND (created_at<clock_timestamp()-interval '1 hour' OR superseded OR NOT EXISTS(
      SELECT 1 FROM public.assignment_notice_preferences p WHERE p.person=n.person AND p.directory=n.directory AND p.registration=n.registration
        AND p.enabled AND p.verified_at=n.verified_at));
  SELECT n.* INTO target FROM public.assignment_notices n
    JOIN public.assignment_notice_preferences p ON p.person=n.person AND p.directory=n.directory AND p.registration=n.registration
    JOIN LATERAL public.assignment_notice_mailbox(n.person,n.directory,n.registration) r ON r.verified_at=p.verified_at
    WHERE n.mail_status='PENDING' AND p.enabled AND n.verified_at=p.verified_at AND NOT n.superseded
    ORDER BY n.created_at,n.id FOR UPDATE OF n SKIP LOCKED LIMIT 1;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT r.address INTO selected_address FROM public.assignment_notice_mailbox(target.person,target.directory,target.registration) r
    WHERE r.verified_at=target.verified_at;
  IF selected_address IS NULL THEN RETURN; END IF;
  -- Serialize one recipient to avoid multiple batches from parallel workers.
  IF NOT pg_try_advisory_xact_lock(hashtext(target.person::text),hashtext(target.directory::text)) THEN RETURN; END IF;
  IF EXISTS(SELECT 1 FROM public.assignment_notices n WHERE n.person=target.person AND n.directory=target.directory AND n.registration=target.registration
    AND n.mail_status='RUNNING') THEN RETURN; END IF;
  job=gen_random_uuid();
  UPDATE public.assignment_notices n SET mail_status='RUNNING',batch_id=job,lease_until=clock_timestamp()+interval '60 seconds'
    WHERE n.person=target.person AND n.directory=target.directory AND n.registration=target.registration AND n.mail_status='PENDING'
      AND n.verified_at=target.verified_at AND NOT n.superseded;
  RETURN QUERY SELECT job, selected_address,target.directory<>'00000000-0000-0000-0000-000000000000'::uuid;
END $$;

-- Existing Graph worker understands dispatch_request/dispatch_proof. Serialize
-- with the advisory sender by binding each proof to its unique batch. The SMTP
-- process runs both sequentially; if another worker replaces the proof, fail closed.
CREATE FUNCTION public.request_assignment_notice_recheck(p_batch uuid,p_address text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE target public.assignment_notices%ROWTYPE;
BEGIN
  SELECT n.* INTO target FROM public.assignment_notices n
    JOIN public.assignment_notice_preferences p ON p.person=n.person AND p.directory=n.directory AND p.registration=n.registration
    JOIN LATERAL public.assignment_notice_mailbox(n.person,n.directory,n.registration) r
      ON r.verified_at=n.verified_at AND r.address=p_address
    WHERE n.batch_id=p_batch AND n.mail_status='RUNNING' AND n.lease_until>clock_timestamp()
      AND p.enabled AND p.verified_at=n.verified_at AND NOT n.superseded LIMIT 1;
  IF NOT FOUND THEN RETURN 'DENIED'; END IF;
  IF target.directory='00000000-0000-0000-0000-000000000000'::uuid THEN RETURN 'LOCAL'; END IF;
  UPDATE public.entra_advisory_accounts a SET dispatch_request=gen_random_uuid(),dispatch_batch=p_batch,
    dispatch_proof=NULL,sync_due=clock_timestamp()
    WHERE a.directory=target.directory AND a.object_id=target.person AND a.activation=target.registration AND public.entra_advisory_live(a)
      AND a.verified_at=target.verified_at;
  IF FOUND THEN RETURN 'WAIT'; END IF;
  RETURN 'DENIED';
END $$;
CREATE FUNCTION public.assignment_notice_recheck_status(p_batch uuid)
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  SELECT COALESCE((SELECT CASE WHEN NOT a.eligible OR NOT a.sync_requested THEN 'DENIED'
    WHEN a.dispatch_batch=p_batch AND a.dispatch_request=a.dispatch_proof AND public.entra_advisory_live(a)
      THEN 'READY' ELSE 'WAIT' END
    FROM public.entra_advisory_accounts a JOIN public.assignment_notices n
    ON n.person=a.object_id AND n.directory=a.directory AND n.registration=a.activation
    WHERE n.batch_id=p_batch AND n.mail_status='RUNNING' AND a.dispatch_batch=p_batch LIMIT 1),'DENIED')
$$;
CREATE FUNCTION public.dispatch_assignment_notice(p_batch uuid,p_address text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE target public.assignment_notices%ROWTYPE;
BEGIN
  SELECT n.* INTO target FROM public.assignment_notices n
    JOIN public.assignment_notice_preferences p ON p.person=n.person AND p.directory=n.directory AND p.registration=n.registration
    JOIN LATERAL public.assignment_notice_mailbox(n.person,n.directory,n.registration) r
      ON r.verified_at=n.verified_at AND r.address=p_address
    WHERE n.batch_id=p_batch AND n.mail_status='RUNNING' AND n.lease_until>clock_timestamp()
      AND p.enabled AND p.verified_at=n.verified_at AND NOT n.superseded LIMIT 1;
  IF NOT FOUND THEN RETURN false; END IF;
  IF target.directory='00000000-0000-0000-0000-000000000000'::uuid THEN RETURN true; END IF;
  UPDATE public.entra_advisory_accounts a SET dispatch_request=NULL,dispatch_batch=NULL,dispatch_proof=NULL
    WHERE a.directory=target.directory AND a.object_id=target.person AND a.activation=target.registration AND a.dispatch_batch=p_batch
      AND a.dispatch_proof=a.dispatch_request AND public.entra_advisory_live(a) AND a.verified_at=target.verified_at;
  RETURN FOUND;
END $$;
CREATE FUNCTION public.finish_assignment_notice_mail(p_batch uuid,p_result text)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  UPDATE public.assignment_notices SET mail_status=p_result,lease_until=NULL
  WHERE batch_id=p_batch AND mail_status='RUNNING' AND lease_until>clock_timestamp()
    AND p_result IN ('ACCEPTED','FAILED','UNCERTAIN','CANCELLED')
$$;
REVOKE ALL ON FUNCTION public.known_entra_assignment_targets(uuid,uuid),
 public.assignment_notice_mailbox(uuid,uuid,uuid),public.assignment_notice_preference(uuid,uuid,uuid),
 public.set_assignment_notice_preference(uuid,uuid,uuid,boolean),public.record_assignment_notice(uuid,uuid,uuid,uuid),
 public.list_assignment_notices(uuid,uuid,uuid),public.assignment_notice_unread(uuid,uuid,uuid),
 public.read_assignment_notices(uuid,uuid,uuid,uuid),public.claim_assignment_notice_mail(),
 public.request_assignment_notice_recheck(uuid,text),public.assignment_notice_recheck_status(uuid),
 public.dispatch_assignment_notice(uuid,text),public.finish_assignment_notice_mail(uuid,text) FROM PUBLIC;
"""

def upgrade() -> None:
    op.execute(DDL)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
