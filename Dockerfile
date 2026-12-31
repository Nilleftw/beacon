FROM docker.io/library/node:24-bookworm-slim AS build-web
WORKDIR /app
RUN npm install --global pnpm@11.25.0
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./web/
RUN pnpm --dir web install --frozen-lockfile
COPY web/*.jsx web/*.mjs web/*.json web/*.scss ./web/
COPY web/app/index.html ./web/app/
COPY LICENSE NOTICE ./
COPY frontend/src/fonts/ ./frontend/src/fonts/
COPY frontend/src/severity-tokens.css frontend/src/AdvisoryTags.tsx frontend/src/advisory-tags.scss ./frontend/src/
COPY frontend/public/ ./frontend/public/
RUN pnpm --dir web build

FROM docker.io/library/python:3.12-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client-17 git ca-certificates gpgv \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o 10001 -g 10001 -m 0700 /run/beacon/backup \
 && touch /run/beacon/backup/.volume
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/app/.venv/bin:$PATH
COPY pyproject.toml uv.lock ./
RUN pip install --no-cache-dir uv==0.13.10 \
 && uv sync --locked --no-dev --no-install-project --no-cache \
 && groupadd --system --gid 10001 beacon \
 && useradd --system --uid 10001 --gid 10001 --no-create-home beacon \
 && install -d -o 10001 -g 10001 -m 0700 /run/beacon/tls /run/beacon/managed-tls /run/beacon/netbox-trust /var/lib/beacon/tls /var/lib/beacon/sources \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/beacon/fortios /var/lib/beacon/fortios-sync /var/lib/beacon/kev-sync /var/lib/beacon/checker /var/lib/beacon/plan \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/beacon/lifecycle-fortinet /var/lib/beacon/lifecycle-cisco \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/beacon/checker-control /var/lib/beacon/checker-credentials /var/lib/beacon/smtp-settings /var/lib/beacon/smtp-heartbeat /var/lib/beacon/entra-settings /var/lib/beacon/maintenance /var/lib/beacon/maintenance-requests \
 && touch /var/lib/beacon/checker/.volume /var/lib/beacon/plan/.volume /var/lib/beacon/checker-control/.volume /var/lib/beacon/checker-credentials/.volume /var/lib/beacon/smtp-heartbeat/.volume /var/lib/beacon/smtp-settings/.volume /var/lib/beacon/entra-settings/.volume /var/lib/beacon/maintenance/.volume /var/lib/beacon/maintenance-requests/.volume \
 && install -d -m 0755 /app/beacon-secrets \
 && touch /app/beacon-secrets/entra-client \
 && touch /var/lib/beacon/tls/.volume /run/beacon/tls/.volume /var/lib/beacon/sources/.volume /var/lib/beacon/fortios/.volume \
          /var/lib/beacon/fortios-sync/.volume /var/lib/beacon/kev-sync/.volume \
          /var/lib/beacon/lifecycle-fortinet/.volume /var/lib/beacon/lifecycle-cisco/.volume
# Keep optional runtime volume preparation independent of locked dependency installation.
RUN install -d -o 10001 -g 10001 -m 0700 /var/lib/beacon/cvelist /var/lib/beacon/vendor-modules /var/lib/beacon/entra-graph-settings \
 && touch /var/lib/beacon/cvelist/.volume /var/lib/beacon/vendor-modules/.volume /var/lib/beacon/entra-graph-settings/.volume \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/beacon/release-notices \
 && touch /var/lib/beacon/release-notices/.volume \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/beacon/netbox-secrets \
 && touch /var/lib/beacon/netbox-secrets/.volume
COPY LICENSE NOTICE ./
COPY alembic.ini ./
COPY beacon/ ./beacon/
COPY migrations/ ./migrations/
COPY tools/ ./tools/
ARG BEACON_RUNTIME_BUILD_REVISION
ARG BEACON_BUILD_REVISION
RUN BEACON_RUNTIME_BUILD_REVISION="${BEACON_BUILD_REVISION:-$BEACON_RUNTIME_BUILD_REVISION}"; if [ -n "$BEACON_RUNTIME_BUILD_REVISION" ]; then \
      printf '%s\n' "$BEACON_RUNTIME_BUILD_REVISION" | grep -Ex '[0-9a-f]{40}' > /app/beacon/_build_revision; \
    fi
COPY --from=build-web /app/web/dist/ ./web/dist/
RUN chmod -R a+rX /app/beacon /app/migrations /app/tools /app/web /app/alembic.ini /app/pyproject.toml
USER 10001:10001
CMD ["python", "-m", "tools.compose_service", "web"]
