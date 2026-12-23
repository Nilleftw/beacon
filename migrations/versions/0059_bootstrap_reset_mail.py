"""Private protected reset intake and execute-only delivery operations."""

from alembic import op

revision = "0059_bootstrap_reset_mail"
down_revision = "0058_bootstrap_enrollment_mail"
branch_labels = None
depends_on = None

DDL = r"""
CREATE TABLE public.bootstrap_reset_intake (
    id uuid PRIMARY KEY,
    username_digest char(64) NOT NULL,
    principal_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    username text NOT NULL,
    auth_mode text NOT NULL,
    marker_stamp char(64) NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX ix_bootstrap_intake_expiry ON public.bootstrap_reset_intake (expires_at,id);
CREATE TABLE public.bootstrap_reset_mail_job (
    singleton boolean PRIMARY KEY CHECK (singleton),
    job_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    username text NOT NULL,
    auth_mode text NOT NULL,
    marker_stamp char(64) NOT NULL,
    credential_stamp char(64) NOT NULL,
    verified_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    next_request_at timestamptz NOT NULL,
    status text NOT NULL,
    lease_until timestamptz,
    CHECK (
        (status = 'RUNNING' AND lease_until IS NOT NULL) OR
        (status IN ('PENDING','ACCEPTED','FAILED','UNCERTAIN') AND lease_until IS NULL)
    )
);
CREATE FUNCTION public.submit_bootstrap_reset_intake(
    p_id uuid,p_digest text,p_principal uuid,p_workspace uuid,p_username text,p_mode text,p_marker text
) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO public.bootstrap_reset_intake (
        id,username_digest,principal_id,workspace_id,username,auth_mode,marker_stamp,expires_at
    )
    SELECT p_id,p_digest,p_principal,p_workspace,p_username,p_mode,p_marker,
           clock_timestamp()+interval '2 minutes'
     WHERE p_digest ~ '^[a-f0-9]{64}$' AND p_marker ~ '^[a-f0-9]{64}$'
       AND p_mode IN ('local','hybrid') AND length(p_username) BETWEEN 1 AND 80
    ON CONFLICT (id) DO NOTHING;
$$;
CREATE FUNCTION public.resolve_bootstrap_reset_intake()
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    entry public.bootstrap_reset_intake%ROWTYPE;
    scoped public.bootstrap_local_credential%ROWTYPE;
    verified_revision timestamptz;
BEGIN
    DELETE FROM public.bootstrap_reset_intake AS i WHERE i.id = (
        SELECT t.id FROM public.bootstrap_reset_intake AS t WHERE t.expires_at > clock_timestamp()
         ORDER BY t.expires_at,t.id LIMIT 1 FOR UPDATE SKIP LOCKED
    ) RETURNING i.* INTO entry;
    IF NOT FOUND OR entry.username_digest <>
            encode(sha256(convert_to(lower(entry.username),'UTF8')),'hex') THEN
        RETURN;
    END IF;
    SELECT * INTO scoped FROM public.bootstrap_recovery_scope(entry.principal_id,
        entry.workspace_id,entry.username,entry.auth_mode,entry.marker_stamp);
    IF NOT FOUND OR entry.expires_at <= clock_timestamp() THEN
        RETURN;
    END IF;
    SELECT a.verified_at INTO verified_revision FROM public.bootstrap_recovery_address AS a
     WHERE a.singleton AND a.principal_id=scoped.principal_id;
    IF NOT FOUND OR EXISTS (
        SELECT 1 FROM public.bootstrap_recovery_challenges AS c
         WHERE c.principal_id=scoped.principal_id AND c.purpose='reset'
           AND c.expires_at>clock_timestamp()
    ) THEN
        RETURN;
    END IF;
    INSERT INTO public.bootstrap_reset_mail_job AS j (
        singleton,job_id,principal_id,workspace_id,username,auth_mode,marker_stamp,
        credential_stamp,verified_at,expires_at,next_request_at,status
    ) VALUES (
        true,entry.id,scoped.principal_id,scoped.workspace_id,scoped.username,scoped.auth_mode,
        entry.marker_stamp,encode(sha256(convert_to(scoped.password_hash,'UTF8')),'hex'),
        verified_revision,entry.expires_at,clock_timestamp()+interval '15 minutes','PENDING'
    ) ON CONFLICT (singleton) DO UPDATE SET
        job_id=EXCLUDED.job_id,principal_id=EXCLUDED.principal_id,workspace_id=EXCLUDED.workspace_id,
        username=EXCLUDED.username,auth_mode=EXCLUDED.auth_mode,marker_stamp=EXCLUDED.marker_stamp,
        credential_stamp=EXCLUDED.credential_stamp,verified_at=EXCLUDED.verified_at,
        expires_at=EXCLUDED.expires_at,next_request_at=EXCLUDED.next_request_at,status='PENDING',lease_until=NULL
    WHERE j.next_request_at<=clock_timestamp()
      AND (j.status<>'RUNNING' OR j.lease_until<=clock_timestamp());
END;
$$;
CREATE FUNCTION public.claim_bootstrap_reset_mail(p_digest text)
RETURNS TABLE(job_id uuid, recipient text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    candidate public.bootstrap_reset_mail_job%ROWTYPE;
    scoped public.bootstrap_local_credential%ROWTYPE;
    dest text;
BEGIN
    IF p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$' THEN
        RETURN;
    END IF;
    SELECT * INTO candidate FROM public.bootstrap_reset_mail_job AS j
     WHERE j.singleton AND j.status='PENDING' AND j.expires_at>clock_timestamp();
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT * INTO scoped FROM public.bootstrap_recovery_scope(candidate.principal_id,
        candidate.workspace_id,candidate.username,candidate.auth_mode,candidate.marker_stamp);
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM 1 FROM public.bootstrap_reset_mail_job AS j
     WHERE j.job_id=candidate.job_id AND j.status='PENDING' AND j.expires_at>clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT a.email INTO dest FROM public.bootstrap_recovery_address AS a
     WHERE a.singleton AND a.principal_id=scoped.principal_id AND a.verified_at=candidate.verified_at;
    IF NOT FOUND OR candidate.credential_stamp <>
        encode(sha256(convert_to(scoped.password_hash,'UTF8')),'hex') THEN
        UPDATE public.bootstrap_reset_mail_job AS j SET status='FAILED' WHERE j.job_id=candidate.job_id;
        RETURN;
    END IF;
    DELETE FROM public.bootstrap_recovery_challenges AS c
     WHERE c.purpose='reset' AND c.principal_id=scoped.principal_id
       AND c.expires_at<=clock_timestamp();
    INSERT INTO public.bootstrap_recovery_challenges
       (purpose,principal_id,email,digest,credential_stamp,session_hash,expires_at)
    VALUES ('reset',scoped.principal_id,dest,p_digest,candidate.credential_stamp,NULL,
            clock_timestamp()+interval '15 minutes') ON CONFLICT (purpose) DO NOTHING;
    IF NOT FOUND THEN
        -- Never reuse or displace an active proof.
        UPDATE public.bootstrap_reset_mail_job AS j SET status='FAILED' WHERE j.job_id=candidate.job_id;
        RETURN;
    END IF;
    UPDATE public.bootstrap_reset_mail_job AS j
       SET status='RUNNING',lease_until=clock_timestamp()+interval '60 seconds'
     WHERE j.job_id=candidate.job_id;
    RETURN QUERY SELECT candidate.job_id,dest;
END;
$$;
CREATE FUNCTION public.finish_bootstrap_reset_mail(p_job uuid,p_digest text,p_status text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    outcome text;
BEGIN
    IF p_status IS NULL OR p_status NOT IN ('ACCEPTED','FAILED','UNCERTAIN') THEN
        RETURN NULL;
    END IF;
    UPDATE public.bootstrap_reset_mail_job AS j
       SET status=CASE WHEN j.lease_until<=clock_timestamp() THEN 'UNCERTAIN' ELSE p_status END,
           lease_until=NULL
      WHERE j.job_id=p_job AND j.status='RUNNING'
        AND EXISTS (SELECT 1 FROM public.bootstrap_recovery_challenges AS c
                    WHERE c.principal_id=j.principal_id AND c.purpose='reset' AND c.digest=p_digest)
    RETURNING j.status INTO outcome;
    RETURN outcome;
END;
$$;
CREATE FUNCTION public.prune_bootstrap_reset_mail()
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM public.bootstrap_reset_intake AS i WHERE i.id IN (
        SELECT old.id FROM public.bootstrap_reset_intake AS old WHERE old.expires_at<=clock_timestamp()
         ORDER BY old.expires_at,old.id LIMIT 100 FOR UPDATE SKIP LOCKED
    );
    DELETE FROM public.bootstrap_reset_mail_job AS j
     WHERE j.next_request_at<=clock_timestamp()
       AND (j.status<>'RUNNING' OR j.lease_until<=clock_timestamp());
END;
$$;
"""

SIGS = (
    "submit_bootstrap_reset_intake(uuid,text,uuid,uuid,text,text,text)",
    "resolve_bootstrap_reset_intake()",
    "claim_bootstrap_reset_mail(text)",
    "finish_bootstrap_reset_mail(uuid,text,text)",
    "prune_bootstrap_reset_mail()",
)


def upgrade() -> None:
    op.execute(DDL)
    for signature in SIGS:
        op.execute(f"REVOKE ALL ON FUNCTION public.{signature} FROM PUBLIC")


def downgrade() -> None:
    for signature in reversed(SIGS):
        op.execute(f"DROP FUNCTION public.{signature}")
    op.execute("DROP TABLE public.bootstrap_reset_mail_job, public.bootstrap_reset_intake")
