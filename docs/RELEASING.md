# Beacon versions and releases

Beacon first shipped publicly as `v0.0.1`. Version numbers describe a build;
environment names describe where that build runs. A pilot deployment is separate
from a public release or production approval.

| Stage | Example | When to use it |
| --- | --- | --- |
| Early public release | `v0.0.1` | Use `v0.x.y` while the project matures; document limitations and verification for each release. |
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

## Release notes for every version

For every new tag, including patches and release candidates, create a separate
`docs/releases/<tag>.md` and a matching GitHub Release body. Keep previous
notes intact. List each note in the [release index](releases/README.md) and add its own row to
the [documentation map](DOCUMENTATION.md). Mark unapproved drafts clearly.

Describe changes since the preceding version, required operator actions,
migration and rollback constraints, known limitations, checks performed and
checks still outstanding. Separate synthetic results from live validation.
After explicit approval, finalize the version note before publishing the source.

At publication, include the actual date, exact tagged commit and verified
image digest in the GitHub Release body. Resolve relative links against the
tagged source. Link to that immutable release record from the version note;
do not require a separate source commit or retag just to add publication metadata.

### Release notification classification

Record the actual release version in `pyproject.toml` and explicitly classify
that same version before building it. This is not inferred from the version
number (especially while Beacon is pre-1.0). For example:

```toml
[tool.beacon.release]
version = "0.2.0"
kind = "feature"  # patch, feature, or major
summary = ["Short, factual user-facing summary"]
```

Only matching, valid artifact metadata can show the one-time What's new dialog.
Use a short list of up to six plain-text lines; the full version-specific notes
remain on GitHub. Patch and unclassified releases show a lightweight confirmation.
The first build supporting notices establishes a baseline, so it does not guess
whether an existing installation was upgraded from an earlier unrecorded version.
Later upgrades, skipped versions and rollbacks are evaluated against that persisted
baseline. Changing only a build revision is not a new numbered release.

## Container images

Once explicitly enabled, **Publish Docker image** runs after successful push CI on the current
`main` revision. It can also be started manually on `main`, with the
same green-CI requirement. It runs the Compose smoke test, publishes a `sha-<revision>` image and checks
that registry visibility matches the explicitly configured mode before
advancing `:stable-v2`. The previous `:stable` tag is frozen at v0.1.1 to avoid deploying an incompatible image with released Compose files. Do not overwrite that tag. Private repositories default to private mode; public
repositories require `BEACON_PUBLISH_VISIBILITY` to be set explicitly. Use the recorded image digest, not a
moving tag, to identify an exact deployment or rollback candidate. The target
package name is `ghcr.io/nilleftw/beacon-app`. The archived private package remains separate and private.
It does not change a running instance; the operator explicitly pulls and recreates the stack.
**Settings → System status** links to **Help → About** for the running version.
**Copy version information** also includes the recorded revision baked into the web image.
It identifies the web build, not another service's digest or sync state. Missing revisions are reported as **Not recorded** rather than guessed.
A passing publish workflow does not certify production SSO, cold-pull
network rules or restore on the intended host.

## Publishing a public release

1. Review the intended revision, newly introduced history and release artifacts
   for secrets, customer or employer information, and vendor material that is
   not licensed for redistribution. Do not expose private archives or older packages.
2. Record the verified revision, known limitations and migration or rollback steps.
   Verify the exact image and a fresh installation with synthetic inventory.
3. Require green CI for the application revision and the published candidate digest.
   Verify the public package can be pulled anonymously. CI never changes package
   visibility itself. Keep public publishing deliberately enabled for `beacon-app`.
4. After approval, create a new tag for the exact tested revision and publish
   its [version-specific release notes](#release-notes-for-every-version) as the GitHub Release body.
   Attach standalone `compose.yaml`, `backup_installation.py` (from `tools/`) and `beacon-compose.zip` with matching Compose
   files and `.env.example`;
   never include generated credentials, inventory or local configuration.
   Record the immutable image digest and known limitations in the release notes.
   Do not move an existing release tag or claim production approval without
   deployment-specific validation.

## Existing installations

For v0.1.1 and earlier, first follow the [namespace migration guide](OPERATIONS.md#namespace-migration-from-v011). The normal in-place upgrade procedure below applies to compatible namespace versions only. Never pull the new image using the old Compose files.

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

2. For upgrade rollback, schedule maintenance and quiesce writes. Routine
   [online backups](OPERATIONS.md#online-application-backup) can run during normal use. Follow the [backup and restore drill](OPERATIONS.md#backup-and-restore-drill).
   Save a consistent database backup including roles, plus a cold snapshot of
   all stopped volumes, keeping ownership, modes and SELinux labels. Include
   pgdata, TLS, bootstrap_config, database_config, all service configs, settings,
   archives, checker data and sync state. Encrypt the original Compose files,
   protected `.env`, secret files, certificates, key material and backups.
   Test recovery under a separate project with isolated copies before cutover.
3. Stage the matching new files separately (`deploy/compose` replaces
   `deploy/unraid` for prebuilt). Keep the original private configuration and
   relative paths. Set `COMPOSE_PROJECT_NAME` in the staged `.env` to the
   **observed** old project. Source installs often used the directory name.
   Check shell, manager and `-p` overrides. Keep the same project for every
   command. If a service manager automatically starts Beacon on host boot,
   record its working directory, Compose files, environment and image mapping.
   Preserve offline overrides and profiles. Do not run first-time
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
   before reopening access. An empty workspace is a stop condition. Update
   any host automatic-start configuration to reference the same staged Compose
   files, project, environment and approved images. Verify its effective
   configuration against the running containers before returning the service
   to normal operation; do not rely on an older checkout at the next boot.
6. On failure stop the new services and preserve diagnostics without secrets.
   If no state changed, return to the original files and digest. After any
   migration or uncertain write, restore the complete matching cold snapshot,
   configuration and secrets under the original project while stopped.
   Never start an older image against a newer schema. Verify the same checks
   before resuming writes. Reconcile any post-backup writes separately.

### Compatibility boundary

Use `BEACON_` settings for installations. Internal service credential
projections use `BEACON_RUNTIME_`; never expose them as public settings.
Starting with schema `0123_session_policy`, an unset or empty
`BEACON_LOCAL_SESSION_MINUTES` uses the saved GUI session policy. Earlier
images rejected empty values; use the matching image and Compose release files.
Explicit numeric deployment ceilings remain enforced. A blank
`BEACON_INITIAL_OPERATOR_PASSWORD` requests generation on a fresh install.
Never use the installer password to reset an existing installation. Preserve
credential boundaries and use one spelling per setting.

For schema `0069_operator_password`, keep the database and bootstrap volume
from the same backup point. Restoring a pre-change snapshot can make a pending
initial password usable again. Keep access restricted and complete local
password setup before reopening the stack. Follow the [first sign-in
instructions](COMPOSE.md#prebuilt-docker-install) on the trusted host only.
The `initial-password` helper stays in the `host-admin` profile, with logging
disabled, no published port, only the database network and read-only bootstrap
access. Never enable this profile globally, pipe output or record the terminal.
The source installer still prompts for an explicit password.

The persisted `BEACON_RUNTIME_INITIAL_KEY`, `BEACON_RUNTIME_SEED_HASH`, `BEACON_RUNTIME_CHANGE_KEY` and setup
digest projection retain their keys and service boundaries. They are internal
values, never installer inputs. Do not copy them into the deployment environment.
Keep `smtp_heartbeat` distinct from `smtp_settings`. Only SMTP writes the
heartbeat and web reads it. Normal stacks start Checker and SMTP workers
without enabling lookups or sending mail. Preserve the matching offline
override to exclude those workers and public feeds. Online stacks start `recovery-mail` in auto mode. The offline overlay
excludes it and the prebuilt Graph worker by default.

The distribution, Python package, application settings, database and role
names, request headers, cookies and internal paths use the Beacon namespace.
An installation from a pre-namespace release requires an explicit,
out-of-place migration and a verified recovery copy. Do not start a new image
against old Compose files or populated legacy volumes. The numeric service
UID/GID remains 10001. An upgrade requires a new sign-in and may reset local
browser display preferences. Keep earlier release files and matching backups
for rollback; do not rewrite published release history.

### Online recovery release gate

Ship the prebuilt Compose definition and image together. Verify the Debian
trixie runtime includes PostgreSQL client 17, migration 0107_beacon_namespace,
the private backup credential projection, internal backup service and optional
host-admin recover service. On both fresh and upgraded stacks, download both
modes during writes and complete the [isolated drill](OPERATIONS.md#online-application-backup).
Check Operator sign-in, Technician and Viewer denial, history, file quarantine,
delivery suppression and refusal to reuse a target. Retain the separate cold
recovery tool. Do not claim production recovery from a successful download alone.
