"""Private typed bootstrap enrollment mail queue without production grants."""

from alembic import op

revision = "0058_bootstrap_enrollment_mail"
down_revision = "0057_bootstrap_recovery"
branch_labels = None
depends_on = None

DDL = r"""
CREATE TABLE public.bootstrap_enrollment_mail_job (
    singleton boolean PRIMARY KEY CHECK (singleton),
    job_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    username text NOT NULL,
    auth_mode text NOT NULL,
    marker_stamp char(64) NOT NULL,
    credential_stamp char(64) NOT NULL,
    session_hash char(64) NOT NULL,
    proposed_email varchar(254),
    status text NOT NULL,
    expires_at timestamptz NOT NULL,
    lease_until timestamptz,
    CHECK (
        (status = 'PENDING' AND proposed_email IS NOT NULL AND lease_until IS NULL) OR
        (status = 'RUNNING' AND proposed_email IS NULL AND lease_until IS NOT NULL) OR
        (status IN ('ACCEPTED','FAILED','UNCERTAIN') AND proposed_email IS NULL AND lease_until IS NULL)
    )
);
CREATE FUNCTION public.bootstrap_enrollment_session(
    p_principal uuid, p_workspace uuid, p_session text
) RETURNS boolean
LANGUAGE sql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.auth_sessions AS s
         WHERE s.id_hash = p_session AND s.principal_id = p_principal
           AND s.selected_customer_tenant_id = p_workspace
           AND s.entra_tenant_id = '00000000-0000-0000-0000-000000000000'
           AND s.expires_at > statement_timestamp()
           AND (s.absolute_expires_at IS NULL OR s.absolute_expires_at > statement_timestamp())
         FOR KEY SHARE
    );
$$;
CREATE FUNCTION public.queue_bootstrap_enrollment(
    p_principal uuid, p_workspace uuid, p_username text, p_mode text, p_marker text,
    p_session text, p_stamp text, p_email text, p_job uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    scoped public.bootstrap_local_credential%ROWTYPE;
    previous_job public.bootstrap_enrollment_mail_job%ROWTYPE;
    now_at timestamptz := clock_timestamp();
BEGIN
    SELECT * INTO scoped FROM public.bootstrap_recovery_scope(
        p_principal, p_workspace, p_username, p_mode, p_marker
    );
    IF NOT FOUND
       OR p_stamp IS DISTINCT FROM encode(sha256(convert_to(scoped.password_hash, 'UTF8')), 'hex')
       OR p_email IS NULL OR p_email !~ '^[^[:space:][:cntrl:]@]+@[^[:space:][:cntrl:]@]+$'
       OR length(p_email) > 254
       OR NOT public.bootstrap_enrollment_session(p_principal,p_workspace,p_session) THEN
        RETURN false;
    END IF;
    SELECT * INTO previous_job FROM public.bootstrap_enrollment_mail_job AS j WHERE j.singleton FOR UPDATE;
    IF FOUND AND (previous_job.job_id = p_job OR (
        previous_job.principal_id = p_principal AND previous_job.session_hash = p_session
        AND previous_job.credential_stamp = p_stamp
        AND (
            (previous_job.status = 'PENDING' AND previous_job.expires_at > now_at
             AND previous_job.proposed_email = p_email)
            OR (previous_job.status IN ('RUNNING','ACCEPTED','UNCERTAIN') AND EXISTS (
                SELECT 1 FROM public.bootstrap_recovery_challenges AS c
                 WHERE c.purpose = 'verify' AND c.principal_id = p_principal
                   AND c.session_hash = p_session AND c.credential_stamp = p_stamp
                   AND c.email = p_email AND c.expires_at > now_at
            ))
        )
    )) THEN
        RETURN true;
    END IF;
    DELETE FROM public.bootstrap_recovery_challenges AS c
     WHERE c.purpose = 'verify' AND c.principal_id = p_principal;
    INSERT INTO public.bootstrap_enrollment_mail_job (
        singleton, job_id, principal_id, workspace_id, username, auth_mode, marker_stamp,
        credential_stamp, session_hash, proposed_email, status, expires_at
    ) VALUES (
        true,p_job,p_principal,p_workspace,p_username,p_mode,p_marker,
        p_stamp,p_session,p_email,'PENDING',now_at+interval '2 minutes'
    ) ON CONFLICT (singleton) DO UPDATE SET
        job_id=EXCLUDED.job_id, principal_id=EXCLUDED.principal_id, workspace_id=EXCLUDED.workspace_id,
        username=EXCLUDED.username, auth_mode=EXCLUDED.auth_mode, marker_stamp=EXCLUDED.marker_stamp,
        credential_stamp=EXCLUDED.credential_stamp, session_hash=EXCLUDED.session_hash,
        proposed_email=EXCLUDED.proposed_email, status='PENDING', expires_at=EXCLUDED.expires_at,
        lease_until=NULL;
    RETURN true;
END;
$$;
CREATE FUNCTION public.claim_bootstrap_enrollment_mail(p_digest text)
RETURNS TABLE(job_id uuid, recipient text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    candidate public.bootstrap_enrollment_mail_job%ROWTYPE;
    scoped public.bootstrap_local_credential%ROWTYPE;
    now_at timestamptz := clock_timestamp();
BEGIN
    IF p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$' THEN
        RETURN;
    END IF;
    SELECT * INTO candidate FROM public.bootstrap_enrollment_mail_job AS j
     WHERE j.singleton AND j.status = 'PENDING' AND j.expires_at > now_at;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT * INTO scoped FROM public.bootstrap_recovery_scope(candidate.principal_id,
        candidate.workspace_id,candidate.username,candidate.auth_mode,candidate.marker_stamp);
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM 1 FROM public.bootstrap_enrollment_mail_job AS j
     WHERE j.job_id = candidate.job_id AND j.status = 'PENDING' AND j.expires_at > clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF candidate.credential_stamp <> encode(sha256(convert_to(scoped.password_hash,'UTF8')), 'hex')
       OR NOT public.bootstrap_enrollment_session(candidate.principal_id,
            candidate.workspace_id,candidate.session_hash) THEN
        UPDATE public.bootstrap_enrollment_mail_job AS j
           SET status='FAILED', proposed_email=NULL WHERE j.job_id=candidate.job_id;
        RETURN;
    END IF;
    INSERT INTO public.bootstrap_recovery_challenges AS c
        (purpose,principal_id,email,digest,credential_stamp,session_hash,expires_at)
    VALUES ('verify',candidate.principal_id,candidate.proposed_email,p_digest,
            candidate.credential_stamp,candidate.session_hash,clock_timestamp()+interval '15 minutes')
    ON CONFLICT (purpose) DO UPDATE SET principal_id=EXCLUDED.principal_id,email=EXCLUDED.email,
        digest=EXCLUDED.digest,credential_stamp=EXCLUDED.credential_stamp,
        session_hash=EXCLUDED.session_hash,expires_at=EXCLUDED.expires_at;
    UPDATE public.bootstrap_enrollment_mail_job AS j
       SET status='RUNNING',proposed_email=NULL,lease_until=clock_timestamp()+interval '60 seconds'
     WHERE j.job_id=candidate.job_id;
    RETURN QUERY SELECT candidate.job_id, candidate.proposed_email::text;
END;
$$;
CREATE FUNCTION public.finish_bootstrap_enrollment_mail(p_job uuid, p_digest text, p_status text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    outcome text;
BEGIN
    IF p_status IS NULL OR p_status NOT IN ('ACCEPTED','FAILED','UNCERTAIN') THEN
        RETURN NULL;
    END IF;
    UPDATE public.bootstrap_enrollment_mail_job AS j
       SET status=CASE WHEN j.lease_until<=clock_timestamp() THEN 'UNCERTAIN' ELSE p_status END,
           lease_until=NULL
     WHERE j.job_id=p_job AND j.status='RUNNING' AND EXISTS (
         SELECT 1 FROM public.bootstrap_recovery_challenges AS c
          WHERE c.principal_id=j.principal_id AND c.purpose='verify' AND c.digest=p_digest
     ) RETURNING j.status INTO outcome;
    RETURN outcome;
END;
$$;
CREATE FUNCTION public.cleanup_bootstrap_recovery()
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM public.bootstrap_enrollment_mail_job AS j
     WHERE (j.status='RUNNING' AND j.lease_until<=clock_timestamp())
        OR (j.status <> 'RUNNING' AND j.expires_at<=clock_timestamp());
    DELETE FROM public.bootstrap_recovery_challenges AS c WHERE c.expires_at<=clock_timestamp();
END;
$$;
"""

SIGNATURES = (
    "bootstrap_enrollment_session(uuid,uuid,text)",
    "queue_bootstrap_enrollment(uuid,uuid,text,text,text,text,text,text,uuid)",
    "claim_bootstrap_enrollment_mail(text)",
    "finish_bootstrap_enrollment_mail(uuid,text,text)",
    "cleanup_bootstrap_recovery()",
)


def upgrade() -> None:
    op.execute(DDL)
    for signature in SIGNATURES:
        op.execute(f"REVOKE ALL ON FUNCTION public.{signature} FROM PUBLIC")


def downgrade() -> None:
    for signature in reversed(SIGNATURES):
        op.execute(f"DROP FUNCTION public.{signature}")
    op.execute("DROP TABLE public.bootstrap_enrollment_mail_job")
