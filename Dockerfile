FROM docker.io/library/node:24-bookworm-slim AS build-web
WORKDIR /app
RUN npm install --global pnpm@11.25.0
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./web/
RUN pnpm --dir web install --frozen-lockfile
COPY web/*.jsx web/*.mjs web/*.json web/*.scss ./web/
COPY web/app/index.html ./web/app/
COPY frontend/src/fonts/ ./frontend/src/fonts/
COPY frontend/src/severity-tokens.css frontend/src/AdvisoryTags.tsx frontend/src/advisory-tags.scss ./frontend/src/
COPY frontend/public/ ./frontend/public/
RUN pnpm --dir web build

FROM docker.io/library/python:3.12-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client-17 \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o 10001 -g 10001 -m 0700 /run/fortiwatch/backup \
 && touch /run/fortiwatch/backup/.volume
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/app/.venv/bin:$PATH
COPY pyproject.toml uv.lock ./
RUN pip install --no-cache-dir uv==0.13.10 \
 && uv sync --locked --no-dev --no-install-project --no-cache \
 && groupadd --system --gid 10001 beacon \
 && useradd --system --uid 10001 --gid 10001 --no-create-home beacon \
 && install -d -o 10001 -g 10001 -m 0700 /run/fortiwatch/tls /var/lib/fortiwatch/tls /var/lib/fortiwatch/sources \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/fortiwatch/fortios /var/lib/fortiwatch/fortios-sync /var/lib/fortiwatch/kev-sync /var/lib/fortiwatch/checker /var/lib/fortiwatch/plan \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/fortiwatch/lifecycle-fortinet /var/lib/fortiwatch/lifecycle-cisco \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/fortiwatch/checker-control /var/lib/fortiwatch/checker-credentials /var/lib/fortiwatch/smtp-settings /var/lib/fortiwatch/smtp-heartbeat /var/lib/fortiwatch/entra-settings /var/lib/fortiwatch/maintenance /var/lib/fortiwatch/maintenance-requests \
 && touch /var/lib/fortiwatch/checker/.volume /var/lib/fortiwatch/plan/.volume /var/lib/fortiwatch/checker-control/.volume /var/lib/fortiwatch/checker-credentials/.volume /var/lib/fortiwatch/smtp-heartbeat/.volume /var/lib/fortiwatch/smtp-settings/.volume /var/lib/fortiwatch/entra-settings/.volume /var/lib/fortiwatch/maintenance/.volume /var/lib/fortiwatch/maintenance-requests/.volume \
 && install -d -m 0755 /app/fortiwatch-secrets \
 && touch /app/fortiwatch-secrets/entra-client \
 && touch /var/lib/fortiwatch/tls/.volume /run/fortiwatch/tls/.volume /var/lib/fortiwatch/sources/.volume /var/lib/fortiwatch/fortios/.volume \
          /var/lib/fortiwatch/fortios-sync/.volume /var/lib/fortiwatch/kev-sync/.volume \
          /var/lib/fortiwatch/lifecycle-fortinet/.volume /var/lib/fortiwatch/lifecycle-cisco/.volume
# Keep optional runtime volume preparation independent of locked dependency installation.
RUN install -d -o 10001 -g 10001 -m 0700 /var/lib/fortiwatch/entra-graph-settings \
 && touch /var/lib/fortiwatch/entra-graph-settings/.volume
COPY LICENSE NOTICE ./
COPY alembic.ini ./
COPY beacon/ ./beacon/
# Compatibility for pre-v0.1.2 Compose inline imports; new code uses beacon.
RUN ln -s beacon /app/fortiwatch
COPY migrations/ ./migrations/
COPY tools/ ./tools/
ARG FW_BUILD_REVISION
ARG BEACON_BUILD_REVISION
RUN FW_BUILD_REVISION="${BEACON_BUILD_REVISION:-$FW_BUILD_REVISION}"; if [ -n "$FW_BUILD_REVISION" ]; then \
      printf '%s\n' "$FW_BUILD_REVISION" | grep -Ex '[0-9a-f]{40}' > /app/beacon/_build_revision; \
    fi
COPY --from=build-web /app/web/dist/ ./web/dist/
RUN chmod -R a+rX /app/beacon /app/migrations /app/tools /app/web /app/alembic.ini /app/pyproject.toml
USER 10001:10001
CMD ["python", "-m", "tools.compose_service", "web"]
