# Beacon versions and releases

Beacon is in pilot. Version numbers describe a build; environment names
describe where that build runs. A pilot deployment is separate from a release.

| Stage | Example | When to use it |
| --- | --- | --- |
| Numbered pilot build | `v0.1.0` | Start here for the first numbered pilot build. Use `v0.x.y` while the first stable release is still in development. |
| Release candidate (RC) | `v1.0.0-rc.1` | The agreed V1 scope is in place and the build could be deployed to production if final verification passes. Fix release blockers and cut `rc.2` if needed. Leave new features for a later version. |
| First stable release | `v1.0.0` | Final verification has passed and the production release is approved. |

Version numbers follow [Semantic Versioning](https://semver.org/). The
leading `v` is the Git tag prefix. After the first stable release, use patches
for compatible fixes, minor versions for compatible features, and major
versions for breaking changes to supported behavior or interfaces.

## Branches, tags and environments

- `main` is the integration branch. It moves as changes are merged.
- A Git tag identifies the exact commit used for a version. This workflow does
  not need a standing release branch. Never move a published version tag to
  different code; issue a new version instead.
- A [GitHub release](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases)
  can attach release notes and artifacts to the tag. Creating a tag or release
  does not deploy the application.
- The pilot can run builds that are not on `main` yet. Before calling a build
  a release candidate, make sure the tagged source reproduces the tested build.
  Record what is actually deployed separately from what is merged.

## What to record for a numbered build

Record the version or candidate number, exact source revision, target
environment, notable changes and known issues. If the deployed frontend and
backend use different revisions, record both. For a release candidate or stable
release, also record verification results and any migration or rollback steps.

## Container images

Once explicitly enabled, **Publish Docker image** runs after successful push CI on the current
`main` revision. It can also be started manually on `main`, with the
same green-CI requirement. It runs the Compose smoke test, publishes a `sha-<revision>` image and checks
that registry visibility matches the explicitly configured mode before
advancing `:stable`. Private repositories default to private mode; public
repositories require `BEACON_PUBLISH_VISIBILITY` to be set explicitly. Use the recorded image digest, not a
moving tag, to identify an exact deployment or rollback candidate. The target
package name is `ghcr.io/nilleftw/beacon-app`. The previous private pilot
package `ghcr.io/nilleftw/beacon` is separate and must remain private; do not
delete or expose its historical versions as part of this release.
It does not change a running instance; the operator explicitly pulls and recreates the stack.
**Settings → System status** shows the short revision baked into the running web image.
This identifies the web build, not the digest or sync state of another service.
Unstamped builds display **Not recorded** rather than guessing from the repository.
A passing publish workflow does not certify production SSO, cold-pull
network rules or restore on the intended host.

## First public release

Do not change repository or package visibility as part of routine CI. Public
release is an explicit operator decision. A public repository and a public
GHCR package are separate settings. Standard hosted GitHub Actions runners
are free for public repositories; keep private runs limited.

1. Review the current source, all reachable Git history, existing GitHub
   issues, pull requests, Actions logs/artifacts and GHCR versions for secrets,
   customer or employer information, and vendor data not licensed for redistribution.
   Do not expose old private packages or unreviewed content. If cleanup is
   required, stop and resolve it before publication.
2. Record the locally verified revision and accepted release limitations. Keep
   the release isolated from production and preserve the rollback image and backups.
3. With the owner's approval, make the repository public and explicitly set
   `BEACON_PUBLISH_VISIBILITY=private` (private staging) if the package remains
   private. Keep `BEACON_PUBLISH_REPOSITORY=Nilleftw/beacon`; the workflow targets
   only the new `beacon-app` package. Integrate the
   reviewed changes and require green push CI and the published candidate digest.
   Alternatively complete this first in the private repository before changing visibility.
4. Review the exact published image and package history, then independently
   approve public package visibility. Set `BEACON_PUBLISH_VISIBILITY=public`
   only after GHCR permits anonymous reads. CI never changes visibility itself.
   Verify the exact `stable` digest by pulling without registry credentials,
   then perform a clean install from the public README with synthetic inventory.
5. Create the approved version tag and GitHub release on that exact revision.
   Include known limitations and the tested installation steps. Do not claim
   production approval until the separate deployment security and restore checks pass.

## First private repository transfer

1. Wait for the reviewed Beacon migration to merge. Check the final main
   revision against the tested candidate and repeat offline verification if
   the tree changed. Record the approved SHA before transferring anything.
2. Use a complete, trusted clone. Check `git rev-parse --is-shallow-repository`
   returns false, `git fsck --full` reports no missing objects, and review
   reachable history for secrets and private data. Stop on any gap or exposure.
   Preserve merge parents and history. The historical quickstart check reads
   the preserved application-owned fixtures under `tests/fixtures/legacy-compose/`.
3. After separate approval, create an empty **private** `Nilleftw/beacon`
   without a starter commit. Keep Actions disabled during import. Transfer only
   `refs/heads/main:refs/heads/main` with automatic tag following disabled.
   Never mirror or push all refs. Compare the destination SHA with the approved
   tip, verify only main and no tags, and set main as default. Issues and PRs
   stay in the original repository. Historical issue links refer there.
4. Recreate required checks, branch protection, review rules, collaborator
   access and Actions policy. Audit repository and organization secrets,
   environments, runners, webhooks and deploy keys separately. Do not copy
   pilot credentials, registry tokens, certificates or installation files.
   CI uses read-only contents. Publishing uses the ephemeral `GITHUB_TOKEN`
   with contents/actions read and packages write. Verify private GHCR visibility,
   repository write access and operator read access. Never reuse the old package
   as a destination. Retain `ghcr.io/nilleftw/fortiwatch-next-unraid` and its
   known-good digests for existing installations and rollback.
5. The publish job defaults to disabled. Only after approval set the repository
   variable `BEACON_PUBLISH_REPOSITORY` to `Nilleftw/beacon`. The image path
   comes from the lowercased repository context with the `-app` suffix,
   deliberately choosing the new release package. A successful current main push
   CI is required even for manual publication. An import with Actions off will
   need a subsequent reviewed push with Actions enabled. **A qualifying run
   also promotes stable.** Leave the variable unset until that is authorized.
   Verify the exact digest, revision, authenticated pull and anonymous denial
   before advertising the image. No registry operation deploys a stack.

## Existing installations

Fresh installations use project `beacon`. Choose either the source stack or
the prebuilt stack on a given project. Never switch layouts in place or run
both with the same project. Never point a fresh install at populated volumes.

1. With the original files and options, record the effective project, profiles,
   overlays, image digests, bind address, port and actual mounts. For example,
   run these commands in the old stack directory with the original project
   selection. Repeat the mount check for all services including stopped ones.

   ```sh
   docker compose ps -a
   docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$(docker compose ps -q db)"
   docker inspect --format '{{range .Mounts}}{{println .Name .Destination}}{{end}}' "$(docker compose ps -q db)"
   docker compose config --volumes
   ```

2. Quiesce writes and follow the [backup and restore drill](OPERATIONS.md#backup-and-restore-drill).
   Save a consistent database backup including roles, plus a cold snapshot of
   all stopped volumes, keeping ownership, modes and SELinux labels. Include
   pgdata, TLS, bootstrap_config, database_config, all service configs, settings,
   archives, checker data and sync state. Encrypt the original Compose files,
   protected `.env`, secret files, certificates, key material and backups.
   Test recovery under a separate project with isolated copies before cutover.
3. Stage the matching new files separately (`deploy/compose` replaces
   `deploy/unraid` for prebuilt). Keep the original private configuration and
   relative paths. Set `COMPOSE_PROJECT_NAME` in the staged `.env` to the
   **observed** old project. The former prebuilt default was
   `fortiwatch-quickstart`. Source installs often used the directory name.
   Check shell, manager and `-p` overrides. Keep the same project for every
   command. Preserve offline overrides and profiles. Do not run first-time
   setup, set a new initial password, rename volumes or use `down -v`.
4. Run `docker compose config --quiet` and compare the resolved volume names
   and bind sources to the inventory locally. Inspect only selected fields,
   since full config output contains secrets. Check that each existing volume
   is present and nonempty. Stop on a mismatch. For prebuilt installs pin the
   approved Beacon digest in the shared image anchor. For source installs
   build the new revision under a distinct local image name and update the
   existing image setting. Retain the old image and files.
5. During the maintenance window stop the old stack, then use the staged stack
   with the same project and `docker compose up -d`. Check initializer/setup
   exit codes, revision, database migration level, TLS fingerprint, existing
   Operator login, customer and device counts, evaluator and enabled workers
   before reopening access. An empty workspace is a stop condition.
6. On failure stop the new services and preserve diagnostics without secrets.
   If no state changed, return to the original files and digest. After any
   migration or uncertain write, restore the complete matching cold snapshot,
   configuration and secrets under the original project while stopped.
   Never start an older image against a newer schema. Verify the same checks
   before resuming writes. Reconcile any post-backup writes separately.

### Compatibility boundary

Use `BEACON_` settings for new installs. Each old Compose input still accepts
its original `FW_` or `FORTIWATCH_` spelling. Nonempty Beacon inputs take
precedence. An explicitly empty session duration remains invalid. A blank
`BEACON_INITIAL_OPERATOR_PASSWORD` explicitly requests generation on a fresh
prebuilt install even if the old alias still exists. Remove obsolete password
settings. Never use either setting to reset an existing installation. Use one
spelling per setting, especially for credential cutover, which rejects
duplicates. Direct Python processes accept Beacon aliases at startup. Existing
Compose service environments, configure output, protected JSON keys and
internal mount destinations keep their previous names so older overlays,
credential inspection and restore tools continue to work.

For schema `0069_operator_password`, keep the database and bootstrap volume
from the same backup point. Restoring a pre-change snapshot can make a pending
initial password usable again. Keep access restricted and complete local
password setup before reopening the stack. Follow the [first sign-in
instructions](COMPOSE.md#prebuilt-docker-install) on the trusted host only.
The `initial-password` helper stays in the `host-admin` profile, with logging
disabled, no published port, only the database network and read-only bootstrap
access. Never enable this profile globally, pipe output or record the terminal.
The source installer still prompts for an explicit password.

The persisted `FW_INITIAL_KEY`, `FW_SEED_HASH`, `FW_CHANGE_KEY` and setup
digest projection retain their keys and service boundaries. They are internal
values, never installer inputs. Do not copy them into the deployment environment.
Keep `smtp_heartbeat` distinct from `smtp_settings`. Only SMTP writes the
heartbeat and web reads it. Normal stacks start Checker and SMTP workers
without enabling lookups or sending mail. Preserve the matching offline
override to exclude those workers and public feeds. Recovery remains opt-in.

The distribution is Beacon. The Python import path stays `fortiwatch` for
existing entry points and migrations. PostgreSQL database and role names,
schema history, cookie names, tenant and webhook headers, browser preference
keys, synthetic handoff formats, Carbon selectors and encrypted credential
paths remain compatible. The numeric service UID/GID stays 10001. New systemd
examples use Beacon unit names and a Beacon checkout. Keep existing timers
until their paths have been reviewed, then disable the old pair before
enabling replacements. Never run duplicate workers. Retire internal names
only with a versioned reader, tested conversion and rollback for each format.
