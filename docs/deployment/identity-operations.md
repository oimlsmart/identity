# Operating the identity service (the OIDC OP at id.oimlsmart.org)

> CANONICAL LOCATION: this document moved to `oimlsmart/identity`
> at the wave-02 extraction (the code it describes lives here). The
> smart monorepo's copy becomes a pointer page in wave 04.

The production discipline for the OIML SMART identity service: the OIDC
Provider (OP) plus its account registry, admin console, and upstream-IdP
linking. Terminology: the OP authenticates users and issues ID tokens;
every service trusting it is a Relying Party (RP) — the platform hub,
the NMI/TL/demo instances today, the register's other services (the
RAG, future tooling) next.

The governing principle: the OP is the federation's single
authentication point. Every discipline below is blast-radius control
around that fact.

## Deploy discipline

- The id instance deploys only on a deliberate act: an `id-v*` tag or a
  workflow dispatch — never on a trunk merge. (The platform hub's
  auto-deploy on v2 push must never carry the OP.)
- Staged proof, single-stage deploy: the `id-v*` tag pipeline proves
  the OIDC contract and the identity e2e legs against the tagged tree,
  then production deploys behind the environment's required reviewers.
  (The separate preview lane of TODO.identity-ops/01 retired
  2026-09-17 — its last duty was staging the replica-reads cycle.)
- Rollback: `wrangler rollback` plus the migration contract —
  expand-only migrations; nothing destructive without a two-release
  overlap, so a rollback never meets a schema it cannot read.
- The pre-deploy contract gate: a golden test of the OIDC surface (the
  discovery document, the JWKS shape, the claims contract, the error
  taxonomy) fails the pipeline before a break reaches an RP.

## Key management

One ES256 pair per deployment. The private key rides the
`OP_SIGNING_KEY` secret — never the repo, never the database, never the
logs. Its public half registers in the `oidc_keys` table on first use;
JWKS serves every active row, so a rotation never strands an in-flight
ID token, and old keys retire by an admin act after the token lifetime
has passed, never automatically mid-flight.

- Availability invariant: the JWKS answer is the registered table, never
  gated on the secret's availability. Signing needs the secret; serving
  public keys does not. A secret mid-propagation (a fresh isolate that
  cannot resolve `OP_SIGNING_KEY` while a `wrangler secret put` rollout
  settles) serves the table as it stands, and a genuinely empty table
  answers an honest empty JWKS, never an unhandled 500. (The 2026-08-24
  flicker: the read path resolved the secret unguarded, so a
  propagation window 500'd the endpoint; oimlsmart/identity#5,
  oimlsmart/smart#181.)
- Registration invariant: `oidc_keys` accepts a public half only from
  the DECLARED `OP_SIGNING_KEY` secret, plus the one dev exception: the
  generated development key registers only when the issuer comes from
  the request origin (`OP_ISSUER` unset, the local dev posture). When
  the binding reads empty mid-propagation on the declared-issuer
  deployment, the resolve falls to the dev generation (the loud warning
  fires), but that ephemeral per-isolate key never enters the keyset
  the RPs validate against; the JWKS serves the registered table as it
  stands (oimlsmart/identity#7).

- The rotation ceremony is a script, not a hand-edit: generate the
  successor pair, declare the secret, JWKS advertises both, retire the
  old row after the longest token lifetime plus margin. Cadence:
  quarterly.
- The compromise runbook: revoke, rotate, and the RP-side effect (RPs
  re-fetch JWKS at their cache TTL — the number is written down), plus
  the comms template.
- Custody honesty: Workers run our code with the key material present;
  the trust boundary is the edge provider plus the review discipline.
  Non-exportable keys (KMS/HSM) are a later, evidence-driven wave.

## The account registry's data lifecycle

- Backups: ALL THREE legs are landed — the nightly scheduled export to
  R2 (the scheduled-exports section below: the timestamped SQL
  snapshot in `oiml-identity-backups`, the bucket's 30-day expiry
  rule, the run's own read-back verification, the failure alarm), the
  weekly automated restore dry-run (the DR section below: the freshest
  snapshot restored into a throwaway local D1 with the assertions in
  CI), and the quarterly restore drill (the DR section below) that
  restores FROM the latest R2 snapshot and proves it byte-clean — the
  R2 path itself is drilled, not just the export. The data-loss window
  is one night, a broken restore path surfaces within a week, and a
  red night is never silent.
- Offboarding: disable revokes sessions and blocks issuance while
  preserving the audit trail; delete is the erasure path and
  anonymizes. On the account page the lighter act sits between the
  two: "end all sessions" signs the account out everywhere without
  touching its ability to sign in again. The account's developer
  tokens (TODO.identity-features/08 — the personal access tokens)
  follow the same line: a disabled account's tokens refuse at the
  exchange (reversible — a re-activation restores them), and the
  erasure removes the token rows outright (the hashes die with the
  account).
  RP-side: existing sessions expire at their own lifetime;
  sensitive acts re-check (the approval queues already do). At the
  ORGANIZATION level (the multi-org membership model), the org's
  administrator disables one membership: the account stops acting as
  that organization (its sessions' context and its tokens' claims fall
  back to the primary binding at once) while the account and its other
  memberships stand.
- The admin audit log (every grant, rotation, offboarding) is retained
  and exportable — the scheme's peer-assessment habit makes the OP's
  own admin log audit evidence.

### The demonstration cast (the declared personas)

The demonstration personas at `@oimlsmart.org` (the smart demo
instance's cast — applicant, ia, tl, utilizer, cs, the kept
System Administration persona: admin (full access), and the
market-surveillance officer (surveillance, the member-state
authority's account, the register's authority audience; smart's
TODO.remain/09), the per-client
role key mirroring the smart instance's claim mapping; a viewer
persona was DELIBERATELY DROPPED — certificates are public and
utilizer@ covers authenticated non-public reads)
are REAL password
accounts on THIS OP, provisioned by declaration: their entries ride the
`OP_ACCOUNT_SEED` Worker secret with the declared fields
(`orgId`, `roles`, `emailVerified`, `password`, `passwordRotate`,
`clientRoles` — the format in `identity.md` §Invite-only enrollment),
and the seed converges exactly those fields at every boot. The
containment is the declaration's shape: each persona's OP-side role set
stays outside every RP's claim mapping, and the only roles a persona
carries are its `clientRoles` for the one client (`oiml-smart-demo`).
The roster itself is the secret's content — the repo keeps no copy.

**No persona credential is ever published or shared.** The owner's
directive (2026-09-23, "WE DO NOT ALLOW PUBLIC LOGINS") revoked the
early shared-demonstration-password posture: each persona's `password`
is a minted random value that exists only inside the secret — never
printed, never committed, never handed out. The ONLY way to act as a
persona is the grant-based assumption through the account chooser
(below), not a password.

Updating the roster (the secret's value is write-only; the new value
is the WHOLE roster):

1. Read the live accounts for reference (read-only):
   `npx wrangler d1 execute oiml-smart-platform-identity --env identity --remote --command "SELECT email, name, role, org_id, provider, active FROM users ORDER BY created_at"`.
2. Compose the new JSON array: every standing entry (the
   administrators, the real people — their rows are never dropped by
   an update; the seed only upserts) plus the persona entries with
   their declared fields. Mint each persona credential fresh
   (`openssl rand -base64 24` per persona, straight into the temp
   file). Keep it out of the repo: a temp file outside any checkout,
   `chmod 600`, removed after the put.
3. `npx wrangler secret put OP_ACCOUNT_SEED --env identity < <the temp file>`
   (stdin, never argv), then delete the temp file.
4. The seed runs lazily per isolate on the next credential-surface
   request; verify with the same read-only SELECT (the personas' rows
   show their org bindings) and the passwords table read
   (`... (SELECT COUNT(*) FROM passwords p WHERE p.user_id = users.id)
   AS has_password ...` — every persona answers 1).

**Rotating a persona credential** (a suspected leak, a personnel
change, or the one-time migration off the revoked shared posture): the
seed never clobbers a standing credential, so the rotation is DECLARED
— the persona entry carries `passwordRotate: true` alongside the fresh
`password`, and the next boot replaces the credential and ends the
persona's standing sessions (a rotated credential leaves nothing
standing). Drop the marker afterwards; the plain `password` field
stays set-if-absent again.

### The persona assumption grants (OP_DEMO_ASSUME_GRANTS)

The chooser's persona rows ride a second declared secret,
`OP_DEMO_ASSUME_GRANTS`:

```json
{ "clientId": "oiml-smart-demo", "grantees": ["tse@ribose.com", "..."] }
```

A grantee who presents a LIVE session sees the declared personas in the
account chooser (badged, the `login_hint` pre-selects) and may assume
one — Google Workspace's "sign in as user" shape: the persona's
session mints WITHOUT the persona's credential, the event journals to
the `op_assumptions` table (who, whom, when, which client), and the
session's `amr` carries the OP-private `assumed` marker so every token
issued under it says so honestly. An account without a grant — and the
signed-out posture — never sees the personas; a malformed declaration
closes the posture (never widens it).

Runbook:

1. Compose the declaration (the grantees are REAL team accounts —
   never a persona's own address; the persona set derives from the
   `OP_ACCOUNT_SEED` entries whose `clientRoles` name the `clientId`).
2. `npx wrangler secret put OP_DEMO_ASSUME_GRANTS --env identity < <the temp file>`,
   then delete the temp file.
3. Verify the arc: sign in as a grantee, open the chooser
   (`prompt=select_account`), assume a persona, and read the journal:
   `npx wrangler d1 execute oiml-smart-platform-identity --env identity --remote --command "SELECT actor_email, persona_email, client_id, created_at FROM op_assumptions ORDER BY created_at DESC LIMIT 10"`.
4. Revoking a grant: re-put the declaration without the address. The
   chooser stops offering the personas to that account at once; a
   standing persona session from an earlier assumption is the
   browser's own live session — end it deliberately
   (`deleteAllUserSessions` through the admin surface) when the
   revocation must bite immediately.

### The automated restore dry-run

The drill's continuous half (identity#73 — TODO.identity-ops/03's
deferred half): the `identity-restore-dryrun` workflow
(`.github/workflows/identity-restore-dryrun.yml`) runs every Wednesday
at 04:17 UTC (an off-herd minute, a few hours after the night's 23:41
UTC export, so the restore source is never more than a day stale) and
is dispatchable by hand any time. Each run:

1. Resolves the freshest snapshot from the Cloudflare API's bucket
   object listing (wrangler carries no `r2 object list`; the pilot
   token carries the R2 object verbs — the same
   `cloudflare-identity-backup` environment and two secrets as the
   nightly; no new owner act) and fetches it read-only.
2. Restores it into a THROWAWAY local D1 (`wrangler d1 execute --local
   --persist-to <a runner-temp dir>` — miniflare-local only; the live
   registry is never written and never named on a remote command; the
   state dies with the runner).
3. Asserts, in order: the SQL applies clean; the restored table set is
   exactly the export's CREATE TABLE set (internal `sqlite_`/`_cf_`
   tables excluded on both sides — the LIKE prefixes are plain, no
   backslash escapes); the restored per-table row counts equal the
   export's per-table INSERT counts (the export is one INSERT per row,
   so the floor is exact); and `d1_migrations` agrees with this repository's
   migration set — the restored bookkeeping is byte-faithful to the
   snapshot's, and every applied name is a file in the canonical set
   (`browser/migrations`, the append-only contract: an applied name
   that is not a migration file
   is drift and fails). A migration file not yet applied is the normal
   merge → apply → tag-deploy window (the migration discipline above):
   logged as a notice, never a failure.

A red run opens (or appends to) the standing issue "Identity restore
dry-run failing — …", the heartbeat's report-failure pattern mirrored
from the nightly. The quarterly drill below stays the human proof —
this leg narrows a broken restore path to a week, inside the bucket's
30-day retention, with up to 30 nights of fallback snapshots behind it.

### Disaster recovery: the restore drill

An untested backup is a hope, not a backup. The drill restores the live
registry into a scratch D1 and proves the restore clean. Cadence:
quarterly, plus before any migration-carrying deploy — and it runs as
the dispatchable `identity-dr-drill` workflow (FIRST GREEN RUN
2026-09-21: 46-table set identical, 45 tables rowid-bounded identical,
sessions drift-down 5 rows = lifecycle; the local path retired
2026-09-21: wrangler's r2 object get needs --remote, and the comparison
outgrew a hand-run). The comparison is ROWID-BOUNDED (the 2026-09-21
finding): the journal tables write continuously, so a plain count diff
against a snapshot even minutes old is never empty — the sound proof
bounds the live count at the snapshot's per-table max rowid, which must
match the restored count for append-only tables; the DIRECTION of any
gap is the verdict (the fourth run's lesson): live EXCEEDING the bound
is impossible for a sound restore — a dropped-row defect shows exactly
that, a red; live BELOW it is post-snapshot deletion (the lifecycle
tables — sessions expire and sweep continuously), a drift-down note,
never a failure.

The credentials posture: the Cloudflare pilot token
(`source ~/.cloudflare-credentials-oimlsmart`), with
`CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` exported explicitly
(the credentials file's account id alone is not picked up
non-interactively). The live database is `oiml-smart-platform-identity`
(D1 id 6d24ab5f-f275-472f-82b1-fd0e3ca6ed96, the `identity` env in
`browser/wrangler.toml`). The backup bucket is `oiml-identity-backups`;
the same credentials posture drives both the export and the R2 object
verbs (wrangler-compatible, no S3 key pair anywhere).

```bash
cd browser
source ~/.cloudflare-credentials-oimlsmart
export CLOUDFLARE_ACCOUNT_ID=06cad8ae9a017c856ab496c6bca9a9d8
export CLOUDFLARE_API_TOKEN="$API_TOKEN"
STAMP=$(date +%Y%m%d)          # the drill's scratch namespace
SCRATCH="identity-dr-drill-$STAMP"

# 1. Fetch the LATEST scheduled snapshot from R2 — the drill's restore
#    source is the artifact the register would actually recover from, so
#    the drill proves the R2 path, not just the export. The key is the
#    one the latest identity-backup run's upload step printed
#    (identity/YYYYMMDD-HHMMZ.sql; the bucket's object list is also
#    visible in the Cloudflare dashboard — wrangler carries no
#    `r2 object list`). For the tightest step-3 diff, dispatch a fresh
#    backup first (Actions → identity-backup → Run workflow) and use
#    THAT run's key: the snapshot is then minutes old and the live
#    side has barely moved.
KEY="identity/<the latest identity-backup run's key>"
npx wrangler r2 object get "oiml-identity-backups/$KEY" \
  --file "/tmp/id-dr-$STAMP.sql"

# 2. Create the scratch database (a throwaway — NEVER the live one) and
#    restore the snapshot into it.
npx wrangler d1 create "$SCRATCH"
npx wrangler d1 execute "$SCRATCH" --remote --file "/tmp/id-dr-$STAMP.sql"

# 3. Compare: the table SET, then the per-table ROW COUNTS — one
#    "name<TAB>count" line per table per side; the diff must be EMPTY.
#    (The internal sqlite_*/_cf_* tables are excluded (substr, not LIKE — SQLite's LIKE has no default escape, so the old '\_' pattern leaked _cf_KV and its COUNT refused: the 2026-09-21 drill's lesson); d1_migrations IS
#    compared — schema parity is part of the proof.)
snapshot() { # $1 = the database name, $2 = the output file
  local db="$1" out="$2"
  local args=(--remote --json)
  [ "$db" = oiml-smart-platform-identity ] && args+=(--env identity)
  local tables
  tables=$(npx wrangler d1 execute "$db" "${args[@]}" \
    --command "SELECT name FROM sqlite_master WHERE type='table' AND substr(name,1,7) != 'sqlite_' AND substr(name,1,4) != '_cf_' ORDER BY name" \
    | node -e 'console.log(JSON.parse(require("fs").readFileSync(0,"utf8"))[0].results.map(r=>r.name).join("\n"))')
  : > "$out"
  while IFS= read -r t; do
    local n
    n=$(npx wrangler d1 execute "$db" "${args[@]}" \
      --command "SELECT COUNT(*) AS n FROM \"$t\"" \
      | node -e 'console.log(JSON.parse(require("fs").readFileSync(0,"utf8"))[0].results[0].n)')
    printf '%s\t%s\n' "$t" "$n" >> "$out"
  done <<< "$tables"
}
snapshot oiml-smart-platform-identity "/tmp/id-dr-$STAMP-live.txt"
snapshot "$SCRATCH"                         "/tmp/id-dr-$STAMP-restored.txt"
diff "/tmp/id-dr-$STAMP-live.txt" "/tmp/id-dr-$STAMP-restored.txt" \
  && echo "DRILL GREEN: table set + row counts identical"

# 4. Destroy the scratch and clean the workspace. The drill leaves
#    NOTHING behind locally; the snapshot stays in R2 under its own
#    30-day expiry.
npx wrangler d1 delete "$SCRATCH" --skip-confirmation
rm -f "/tmp/id-dr-$STAMP.sql" "/tmp/id-dr-$STAMP-live.txt" "/tmp/id-dr-$STAMP-restored.txt"
```

The comparison in step 3 is a per-table row-count diff, not a spot
check: every table on the live side exists on the scratch with the same
count, and no extra table appears. A mismatch is either the honest
drift of a snapshot older than the drill minute (rows written since
the snapshot — re-run against a freshly dispatched backup's key, step
1) or a failed drill. A REAL mismatch is an incident — the restore
path is broken and the next migration-carrying deploy does NOT
proceed on an unproven backup.

### Scheduled exports: the nightly D1 → R2 backup

The other half of the backup discipline (TODO.identity-ops/03): the
`identity-backup` workflow (`.github/workflows/identity-backup.yml`)
exports the live registry every night at 23:41 UTC (an off-herd
minute; dispatchable by hand any time) and uploads the SQL text to
the R2 bucket `oiml-identity-backups` under a timestamped key:

    identity/YYYYMMDD-HHMMZ.sql

The artifact is exactly the drill's export shape (SQL text), so the
drill's restore — step 2 onward above — applies verbatim to any
nightly snapshot.

- Cadence: nightly. The data-loss window is one day plus whatever the
  standing issue's age says (a red night is never silent — below).
- Retention: 30 days, enforced by the BUCKET's lifecycle rule, not by
  the workflow — the one-time `expire-30-days` rule (prefix
  `identity/`, objects expire 30 days after upload) was applied
  2026-09-07 from the operator's local credentials (the drill's
  credentials posture):

  ```bash
  npx wrangler r2 bucket lifecycle add oiml-identity-backups \
    expire-30-days identity/ --expire-days 30 --force
  ```

  A bucket-side rule can never delete the aging survivors because the
  export broke — there is no prune code to run on a red night. The
  workflow re-asserts the rule's presence every night (the
  retention-posture leg), so a deleted or drifted rule alarms instead
  of silently hoarding. (It governs the SNAPSHOTS; the admin audit
  journal itself is retained for the life of the registry, per the
  dashboard's retention statement.)
- The run's own verification: a sanity gate on the export before
  upload (non-empty, carries CREATE TABLE statements), then a
  read-back after upload (a byte-length compare and a byte-identical
  `cmp` on the downloaded copy). A landed-but-corrupt object fails
  the night, never the restore. The restore PATH is proven twice over:
  the quarterly drill restores FROM the latest of these snapshots
  (step 1 above), so the R2 path itself is drilled, not just the
  export — and the automated restore dry-run (the DR section's first
  subsection) restores the freshest snapshot into a throwaway local D1
  every week with the drill's assertions in CI.
- The failure alarm: a red run opens (or appends to) the standing
  issue "Identity backup failing — …", the heartbeat's
  report-failure pattern.

Fetching a backup, operator-local (the drill's credentials posture —
the same pilot token drives the R2 object verbs; wrangler carries no
`r2 object list`, so the freshest key comes from the latest
identity-backup run's upload-step log line or the dashboard's object
list):

```bash
cd browser
source ~/.cloudflare-credentials-oimlsmart
export CLOUDFLARE_ACCOUNT_ID=06cad8ae9a017c856ab496c6bca9a9d8
export CLOUDFLARE_API_TOKEN="$API_TOKEN"

# fetch one night, then restore it through the drill's step 2 onward
npx wrangler r2 object get \
  "oiml-identity-backups/identity/20260907-2341Z.sql" \
  --file /tmp/identity-snapshot.sql
```

The one-time provisioning — OWNER ACTS, done once, never by the
workflow (all landed 2026-09-07):

1. The bucket (the register operator's account, the coordinator): the private
   `oiml-identity-backups` — no public access, no custom domain.
2. The lifecycle rule (above): `expire-30-days` on prefix
   `identity/`. Re-apply with the same command if the nightly
   retention-posture leg ever reports it missing.
3. The GitHub environment `cloudflare-identity-backup` — WITHOUT
   required reviewers, on purpose: a nightly job cannot wait on an
   approval (the production environment's gate would stall it; the
   contrast is the point) — carrying the two secrets:
   `CLOUDFLARE_ACCOUNT_ID` (the register operator's account id) and
   `CLOUDFLARE_API_TOKEN` (the Cloudflare pilot token,
   wrangler-compatible — it carries the export AND the R2 object
   verbs; no S3 key pair exists in this lane).

Until act 3 lands, the workflow's guard leg fails honestly and the
standing issue says exactly that.

### The audit journal's retention (TODO.restructure/27 item 4)

The auditEvents journal grows unbounded by default: the no-purge
posture retains every event for the life of the registry (the panels'
statement says so). A retention window is the OWNER's decision, in
days, carried by AUDIT_RETENTION_DAYS — the code never supplies a
default N. Setting the policy means setting the var in BOTH places:

1. The GitHub repository VARIABLE (Settings → Secrets and variables →
   Actions → Variables) drives the nightly run: the
   identity-audit-retention workflow (23:53 UTC, twelve minutes after the
   backup export — the purged rows always survive in that night's R2
   snapshot, thirty nights of them) runs
   `npx tsx scripts/op-audit-retention.ts --remote --apply`, purging
   events strictly older than the window, serial page by serial page.
   UNSET (or empty) = the clean no-op: the step prints the posture
   line, touches nothing, stays green.
2. The WORKER var (the identity env in wrangler.toml) drives the
   dashboard's retention statement, which stays honest under both flag
   states (server/audit-retention.ts resolves the statement from the
   same parse). A set-but-malformed value fails the run and the
   statement loudly, never guesses.

The one-time provisioning — OWNER ACTS, only when setting a window:
the GitHub environment `cloudflare-identity-retention` — WITHOUT
required reviewers (the backup environment's precedent: a nightly job
cannot wait on an approval) — carrying `CLOUDFLARE_ACCOUNT_ID` and a
`CLOUDFLARE_API_TOKEN` with the D1 write verbs on
oiml-smart-platform-identity. The operator-local rehearsal and dry-run
postures run against a scratch SQLite through the store seam:

```bash
cd browser
# the dry-run (counts, deletes nothing) against the live registry:
AUDIT_RETENTION_DAYS=365 npx tsx scripts/op-audit-retention.ts --remote
# the rehearsal on a scratch file (the same verbs the server runs):
AUDIT_RETENTION_DAYS=30 npx tsx scripts/op-audit-retention.ts \
  --db .cache/id-01/identity.db            # dry-run; --apply purges
```

### D1 replica reads (TODO.restructure/28-E)

The store's D1 statements can ride Cloudflare's Sessions API —
`withSession('first-primary')`, one session per store instance (the
isolate's): the first query of the isolate pins the primary (the
freshest bookmark), every query after it may serve from a read
replica, writes land on the primary and advance the session's
bookmark, and the session's sequential consistency carries the
read-my-own-writes guarantee — a write-then-read sequence always
observes its own write. The bounded-write discipline is unchanged:
session-routed writes race the same STORE_WRITE_BUDGET_MS budget.

The flag is `D1_REPLICA_READS` in the Worker vars — exactly `1`
enables, UNSET (the shipping default) keeps every statement on the
raw binding exactly as before. Two reasons it ships OFF:

1. The verification gap: local suites prove the routing on SQLite
   facades only; actual replica serving is the D1 runtime's, proven
   only in the deploy pipeline.
2. Read replication must ALSO be enabled on the database itself
   (dashboard: D1 → the database → Settings → Enable Read Replication;
   or REST `read_replication.mode: auto`) — without it, sessions are
   a harmless no-op (every query continues on the primary). The
   database-level switch is the owner's act, never a code change.

The rollout completed 2026-09-17 (the owner's call, retiring the
preview lane): the preview cycle verified the posture on real D1
(read_replication was already `auto` there), and the flag went LIVE
in production with id-v2026.09.17-1 — `D1_REPLICA_READS = "1"` in
`[env.identity.vars]`, with `SERVER_TIMING = "1"` riding along as
the instrument (every answer's header names the store phase's calls
+ time).

Watching it live: `meta.served_by_region` / `meta.served_by_primary`
on the production D1 queries (wrangler tail, the Workers logs) and
the Server-Timing store phases on the public answers — the flag's
only observable effects are where reads serve from and the
read-path latency. NOTE: read replication must ALSO be enabled on
the PRODUCTION database itself (dashboard: D1 → the database →
Settings → Enable Read Replication; or REST
`read_replication.mode: auto`) — without it, sessions are a
harmless no-op (every query continues on the primary; correctness
unaffected, only the latency win is absent). The database-level
switch is the owner's act, never a code change.

Turning the flag back off is equally the owner's act: unset the var
(a fresh deploy/isolate picks it up) — the database-level read
replication may stay (an unreplicated-reader database is the
Sessions-less posture; billing is identical either way).

## The participant registry's bootstrap (TODO.identity-features/10)

The organization registry's production population is the authoritative
OIML directory: `browser/data/org-registry.bootstrap.yaml` (217 rows —
63 member states, 66 corresponding members, 14 issuing authorities, 32
test-laboratory associations, 31 utilizers, 11 associates — fetched from
oiml.org 2026-08-29, the per-row provenance in the file). The importer
(`browser/server/import-org-registry.ts`, driven by
`browser/scripts/import-org-registry.ts`) upserts through the server's
own designation-link validation; it never deletes a row, never touches
curated contacts, and never resurrects a disabled org.

The apply is a deliberate act (the coordinator reviews the dataset
first). The rehearsal + apply, from `browser/`:

```sh
# 1. the rehearsal on a scratch SQLite (no Cloudflare anything)
npx tsx scripts/import-org-registry.ts --db .cache/bootstrap-proof/identity.db
npx tsx scripts/import-org-registry.ts --db .cache/bootstrap-proof/identity.db --execute
npx tsx scripts/import-org-registry.ts --db .cache/bootstrap-proof/identity.db   # the re-plan: 217 unchanged

# 2. the plan against the LIVE registry (read-only) + the apply SQL.
#    The operator's wrangler credentials ride the environment; with more
#    than one account on the token, name the register operator's account:
export CLOUDFLARE_ACCOUNT_ID=<the OIML SMART account id>   # `npx wrangler whoami` lists them
npx tsx scripts/import-org-registry.ts --remote            # prints the plan, emits the SQL (default .cache/org-registry.bootstrap.sql)
#    — review the printed plan (217 create on a fresh registry) and the
#    emitted SQL; both name every row they touch.

# 3. the apply (the deliberate act; the same D1 the deploy gates name)
npx wrangler d1 execute oiml-smart-platform-identity --remote --config wrangler.toml --env identity --file .cache/org-registry.bootstrap.sql

# 4. the verification (read-only)
npx wrangler d1 execute oiml-smart-platform-identity --remote --config wrangler.toml --env identity --json \
  --command "SELECT kind, COUNT(*) AS n FROM org_registry GROUP BY kind ORDER BY kind"
#    expect: associate 11, corresponding-member 66, issuing-authority 14,
#    member-state 63, test-laboratory 32, utilizer 31
```

Re-runnable by construction: the re-import's plan is all-`unchanged`
when the registry already carries the dataset. A directory refresh
re-edits the YAML (never the rows by hand for the bootstrap-managed
fields) and re-runs the same commands; the plan's update list IS the
review of what changed.

## Availability and monitoring

- The heartbeat, independent of the platform: a scheduled probe hitting
  the discovery document, JWKS, and a synthetic RP claim; a red probe
  opens or updates a standing issue (the demo-reset pattern).
- The latency-budget bell (2026-09-23): the heartbeat's
  degradation-watch job also reads https://status.oimlsmart.org — any
  component the status worker marks Degraded (a passing probe over its
  latency budget) opens or appends the standing issue, and a clean page
  closes it with the recovery comment. A latency window can therefore
  never again sit on the status page unnoticed: the instrument's
  `Degraded` badge IS the alert.
- Degraded mode: existing RP sessions ride their own cookies (OP down
  does not mean logged out); new logins fail honestly on a plain status
  page; the demo instances' local demo accounts stay available as the
  clearly-marked development posture.
- The stated SLO: 99.9% monthly, measured by the heartbeat. The
  published statement is `identity-slo.md` (next to this runbook); the
  public read is https://status.oimlsmart.org, and the admin dashboard's
  SLO panel reads the heartbeat workflow's own run history.

## The admin dashboard

The OP's admin console (`/op/admin`, admin/cs_admin gated) is the
operations surface: the overview (accounts by lifecycle state, the
14-day sign-in series, today's anomaly counts, the SLO panel read from
the heartbeat workflow's own run history), the aggregate live-session
view with the act ladder (end one session; end all of an account's
sessions, the light act; deactivate the account, the heavy act, which
also revokes issued tokens and blocks issuance), the account registry,
the relying-party registry with per-client issuance activity, and the
security + audit page (the signals, the queryable and CSV-exportable
audit log, the quarterly access review's live version).

The rules the surface keeps, stated once:

- Every administrative act writes an audit event naming the actor; the
  dashboard is a read surface over the audit journal, the store, and
  the heartbeat's history, never a separate data pipeline.
- Session views never expose token values; the revocation acts ride the
  store's own session-deletion halves.
- Retention: the audit journal is retained for the life of the registry
  (no automated purge); the heartbeat history is retained by GitHub
  Actions under its own policy; the dashboard computes its counters at
  request time and stores nothing. The panels carry this statement. —
  UNLESS the owner sets a retention window (see "The audit journal's
  retention" below): with AUDIT_RETENTION_DAYS set, the panels' first
  sentence changes to the window (the statement resolves from the same
  var the purge does, so it stays honest under both flag states).
- The security signals and their thresholds are stated on the page: the
  failed-login burst rule (one account or address with 5+ failures
  inside 24 hours), the token-endpoint refusals by error class, the
  rate-limit trips by caller and path, the week's new upstream links
  and client registrations.
- The heartbeat read is unauthenticated against the public GitHub API
  (this repository is public), cached per isolate for five minutes, and
  degrades to the workflow link when the read fails; the
  `OP_HEARTBEAT_API_BASE` / `OP_HEARTBEAT_REPO` /
  `OP_HEARTBEAT_WORKFLOW` envs override the source for tests and
  forks.

## Security practice

- The identity e2e legs are the named pre-deploy gate.
- The token endpoint is rate-limited; PKCE is enforced everywhere; the
  redirect-URI registry is exact-match.
- The quarterly access review: a script answers "who holds OP admin"
  from the registry, posted for review.
- The OP's dependency cone stays minimal and listed.
- Upstream-IdP onboarding (GitHub today; the member bodies' identity
  providers next) is a config act with this runbook's page, never a
  code change.

## SOTA config gates (the modern wave)

Each item below ships in the build but stays **OFF until you arm it** —
the gate posture: declare the env(s), the feature flips on, every
answer with the env unset is byte-identical to the pre-feature answer.
The flip is a redeploy (no data migration). The RP-facing half (PAR,
JARM, `login_hint`, the account chooser, the typed SDK) is documented
in `docs/integration/identity-modern-features.md`.

### security.txt (RFC 9116)

`GET /.well-known/security.txt` answers the standard security contact
record. The current value (the GitHub private security advisories as
the monitored channel, the yearly expiry, the canonical link, the
policy pointer):

```
Contact: https://github.com/oimlsmart/identity/security/advisories/new
Expires: 2027-09-20T00:00:00Z
Preferred-Languages: en, fr
Canonical: https://id.oimlsmart.org/.well-known/security.txt
Policy: https://github.com/oimlsmart/identity/blob/main/docs/deployment/identity.md
```

The contact URL and the `Policy` pointer are hard-coded — they name
this repository and the runbook that documents the disclosure posture.
**The yearly `Expires` is the only thing the deploy review refreshes:**
edit the date in `browser/server/app.ts` and ship a tag. The record
is the honest channel for vulnerability reports; never an invented
mailbox.

### Turnstile (Cloudflare bot challenge)

Arm the gate on the public sign-up + sign-in + join intake routes:

```
TURNSTILE_SITE_KEY=<the site's site key>
TURNSTILE_SECRET=<the site's secret>            # wrangler secret put
```

**Both must be declared** — either alone leaves the feature OFF (the
gate checks both halves before flipping on, never one without the
other). With both set, the gate middleware validates the
`cf-turnstile-response` token at `/api/op/login`, `/api/op/register`,
and `/api/op/join-requests`; a missing or failing token refuses with
the same error shape as a wrong credential — never a custom Turnstile
page, the human sees the standard form's error. The UI half ships
armed-aware: `/api/config` carries the public site key only when both
declarations stand, and the sign-in, register, and join pages mount
the widget and send the token exactly then — an unarmed deployment
never loads Cloudflare's script. The default flow carries no challenge
(byte-identical).

The posture: Turnstile is the bot-stopper of last resort for the
public surfaces. Real abuse control sits at the rate limiter
(`OP_RATE_LIMIT_CAPACITY`, §Availability) and the per-account
backoff ladder (`OP_LOGIN_BACKOFF_BASE_MS`, §Deploy). Turnstile is
the cheapest layer ABOVE those — flip it on when the public intake
sees measurable automation, leave it off otherwise (the env check
cost is the only overhead when off).

### SCIM 2.0 provisioning (RFC 7644)

The HR-side enterprise lifecycle (Okta, Microsoft Entra, the typical
SCIM connectors): an HR system provisions and deprovisions accounts
through `/scim/v2/Users`. The credential is a dedicated bearer
(`SCIM_BEARER_TOKEN`, a Worker secret) — the Okta/Auth0 SCIM norm, one
token per connector, scoped to the SCIM surface only. **The PAT-
scoped SCIM bearer is deliberately not built** — the PAT grammar is
client-service-derived and a synthetic `scim` service would contort
it; a dedicated token IS the scoped credential (only-SCIM by
construction).

```
SCIM_BEARER_TOKEN=<a long random bearer>        # wrangler secret put
```

**Unset = the surface answers 404** (it does not exist — the Turnstile
pattern). The wire:

```
POST   /scim/v2/Users       — create (the invited account + emailed setup link)
GET    /scim/v2/Users       — list (pagination + filter=userName eq "…")
GET    /scim/v2/Users/:id   — projection
PATCH  /scim/v2/Users/:id   — update (the active replace; everything else refuses
                                400 scimType=invalidPath)
DELETE /scim/v2/Users/:id   — deactivate (NEVER the erase — the row stays auditable)
```

The supported filter grammar is `userName eq "<email>"` ONLY —
anything else refuses `400 scimType=invalid_filter` (RFC 7644 §3.4.2.1,
never a silent mis-answer). The mapping: SCIM rides the existing
account model (`createOpAccount`, the enrollment invite,
`setUserActive`, `deleteAllUserSessions`) — never a second account
store. An erased account never appears in list responses.

The operator's runbook: mint a long random bearer, `wrangler secret
put SCIM_BEARER_TOKEN`, paste it into the HR connector's SCIM
configuration, point the connector's base URL at
`{issuer}/scim/v2`. Rotation: `wrangler secret put` a fresh value,
update the connector; the old token stops working at the Worker
secret propagation. The RP-side brief — the typed SCIM operations an
HR connector's SDK integrates against — is in §5b of
`identity-modern-features.md` (`scimListUsers`, `scimCreateUser`,
`scimGetUser`, `scimPatchUser`, `scimDeleteUser`).

### OTel trace export (W3C traceparent + OTLP/HTTP JSON)

The trace-context seam: the OP honors an inbound `traceparent` header
(W3C), generates a fresh child span per request, echoes the new
`traceparent` on the answer, and — when armed — exports the span to
an OTLP/HTTP JSON collector.

```
OTEL_EXPORTER_OTLP_ENDPOINT=https://collector.example.com/v1/traces
OTEL_SERVICE_NAME=oiml-identity                  # OPTIONAL, default 'oiml-identity'
```

**Unset = byte-identical** (no header, no fetch). When set, every
request exports ONE span (fire-and-forget, never in the answer's path
— a collector failure never fails the request). The span carries the
method, path, status, duration, request id, and the store phase
(duration + call count, the Server-Timing mirror). The export
posture: `application/json` to `/v1/traces`, `service.name` from
`OTEL_SERVICE_NAME`.

The `traceparent` echo works WITHOUT `OTEL_EXPORTER_OTLP_ENDPOINT`
set — the seam is independent. If you only want propagation without
export, leave the endpoint unset.

### The second factor's email fallback (the 2026-10-10 arc)

The emailed sign-in code is a STANDING choice: whenever a second-factor
challenge exists, an account whose primary address is verified is
offered "Email me a sign-in code" — the mailbox proof is the factor.
Six digits, hashed on the challenge row (the recovery-code posture),
expiring with the challenge (5 minutes), single-use, the wrong-code
ladder shared with every other method, the resend window 45 s (a
FAILED send stamps nothing — the retry is immediate). It answers a
challenge; it never forces one (a password-only account still signs in
with the password alone).

The operator's unlock procedure, in order of preference:

1. **Nothing.** The holder self-serves: the emailed code is always
   offered at the challenge for a verified primary.
2. **The override door** (the rare unverified-primary case):
   Administration → Members → the account's row → "Allow email
   sign-in (24 h)" (`POST /api/op/accounts/:id/email-fallback`,
   1–72 h, `DELETE` to close). The account is MAILED that the door
   opened (with "go back and sign in again" — a challenge's methods
   freeze at sign-in).
3. The password reset — whose completion now carries the reset's FULL
   MEANING: every session, access token, refresh family, unconsumed
   code, and pending authorization minted under the old credential
   dies (the deactivation act's revocation primitive), the relying
   parties are told through the backchannel fan-out, and the proof's
   own session stands alone. A phished session — web or delegated —
   does not survive the victim's recovery.
4. **The factor sweep rides the reset too (2026-10-12, the cold-eyes
   audit):** every sign-in factor on the account — passkeys,
   authenticator apps, recovery codes, pending challenges — is removed
   with the old credential. A factor enrolled by a session hijacker
   (above all an attacker passkey: a PRIMARY login needing no
   password) must not outlive the act whose whole meaning is "the old
   credential's era is over". The completion's notice names the sweep
   and tells the holder to re-enroll the factors they recognize from
   the account console's Security settings — the audit event carries
   `factorsRevokedUnderOldCredential`, the webhook's
   `account.password` payload the same key. The admin-granted email
   fallback is NOT a factor row: the override door's allowance
   survives the sweep (the unlock ladder stands).

**The mailer's critical lane.** The three entry-gating mails (the
invite, the reset link, the sign-in code) draw per-recipient budgets —
`MAIL_RATE_LIMIT_CRITICAL_CAPACITY` (default 30/hour), beside the
notices' `MAIL_RATE_LIMIT_CAPACITY` (5/hour). **Per CLASS since
2026-10-13:** the reset link, the sign-in code, and the invite each
draw their OWN bucket (`critical:reset:` / `critical:otp:` /
`critical:invite:`) — a scripted reset flood burns the victim's RESET
lane only; the sign-in codes and the invites stay deliverable. Every
completed sign-in clears all lanes for the account's addresses (the
real holder's return ends the counted flood). A rate-limited send is
audited (`email.rate_limited`, the lane named down to the class).

**The anonymous reset's remaining bounds** (2026-10-13): the reset's
unknown-address path pays a full-cost hash stand-in (the enumeration
timing oracle closes), and the reset POST rides the OP rate limiter +
Turnstile. The app-level floor ends here; the edge-level answer to a
distributed reset flood is a **Cloudflare WAF rate rule** on
`/api/op/login/reset` (POST; ~10 requests/minute per IP, challenge
rather than block), an OPS act on the zone — the app cannot see a
botnet's many addresses.

**The fresh-proof gate.** Factor enrollment (a passkey, an
authenticator app, recovery-code regeneration) demands a proof born
inside five minutes: the acting session's own birth (every sign-in
mints the session) or the step-up stamp (the account console's
password re-entry — `/api/op/step-up` extends the window on demand). A
session hijacker holding only the cookie cannot plant a factor; the
victim's ordinary flow never meets the gate.

**The new audit actions** (the activity feeds carry their labels):
`account.email_fallback_granted` / `account.email_fallback_revoked`
(the override door), `factor.email_otp_sent` (every mailed code),
`account.sign_in` with method `password+email_otp`,
`factor.enrollment_step_up` (the fresh-proof gate's demand).

### The public join doors (2026-10-13)

The join page leads with a question — the account-creation front door
(the sign-in page's single "Request an account" card lands here). Seven
entries: six doors whose answer dictates the form and the lane, plus
the registry-verified handoff:

| Door | Form | Lane |
|---|---|---|
| An OIML-CS Issuing Authority | the register picker, IA orgs only + the kind-bounded staff role | the org's administrator approves |
| An OIML-CS Test Laboratory | the register picker, TL orgs only | the org's administrator approves |
| An OIML Member (Member State or Corresponding Member) | the register picker, the four member kinds; the read/access roles only | the org's administrator approves |
| A manufacturer of measuring instruments | the organization's name + country; the domain hint decides who decides | its manufacturer org's administrator, or BIML for the founding |
| I work for the OIML/BIML | given names + family name + work email | **no queue** — see below |
| Others | the organization's name; the note | BIML verifies the participation (PD-03/PD-09) |
| **My organization is in the OIML registry — verify with my work email** | hands off to `/op/self-register` (the four-gate flow: eligibility → attribution → the emailed proof → setup) | the member-domains registry verifies; no queue when the domain matches |

**The pre-approved domain (0043):** the register picker's cards show the
org's verified email domains (`org_registry.email_domains`, imported
from the member-domains pipeline's artifact — 161 of 174 member rows
carry at least one; the rest honestly show none until the artifact
lists them). The form compares the typed address live: on the domain,
the request goes straight to the administrator; off it, the request
still files and the administrator sees the same mismatch (the queue's
domain hint). Refresh after a pipeline sync:

    npx tsx -e "…" # the match is by normalized org name, then the
                   # ISO suffix (cm-<iso>/ms-<iso>); regenerate
                   # UPDATE org_registry SET email_domains = … rows
                   # from src/generated/domains.json and run them
                   # through wrangler d1 execute --remote

**Structured names (0043):** every door collects given names + family
name (the OIDC claims' vocabulary); the queue row carries them and the
approval mints the account with the columns set — `users.name` stays
the derived display string. The legacy single-string `name` shape still
answers on the API (the admin invite is unchanged).

**The roster is the real one:** the demonstration cast (EX1, XX1,
mfr-acme) is DISABLED on the production registry — the public picker
lists 14 Issuing Authorities (the full OIML-CS roster), 33 test
laboratories, and the 174 member organizations. The demo cast lives in
the seeds and the e2e fixtures, never on the public roster.

**The BIML door** is the operator's own, domain-proven: the intake
accepts `org_kind: 'biml'`, checks the address's domain against
`OP_BIML_DOMAINS` (default `oiml.org`; a comma list), and — on match —
runs the admin-invite ceremony self-served: the account is minted
UNREACHABLE (no password; the invite posture), bound to the instance's
own org (`identity.org_id`) with the floor role (`viewer` — the admins
promote; a public form never grants), and the one-time 24 h setup link
goes by email only. The link IS the decision: no queue row, no admin
act. Bounds: the OP rate limiter, Turnstile on the POST, the critical
mail lane's per-recipient budget, one account per address (a second ask
answers 409 with the sign-in pointer), and a non-BIML domain refuses
with nothing minted. The act audits `account.invite` with
`invitedBy: 'join-biml'`.

### Webhooks (account lifecycle events)

Six events ride webhooks today (the whitelist in
`browser/server/webhooks/events.ts` — the audit journal's action
names verbatim, never a translation layer):

```
account.password           — a password change (both ceremonies carry
                             what died under the old credential:
                             revokedUnderOldCredential — and, on the
                             reset path, factorsRevokedUnderOldCredential)
account.session_revoked    — any session-ending act (RP, console, admin, deactivation)
account.pat_minted         — a personal access token was minted
account.pat_revoked        — a PAT was revoked
factor.totp_enrolled       — a TOTP factor was added
factor.passkey_enrolled    — a WebAuthn/passkey factor was added
factor.email_otp_sent      — an emailed sign-in code was minted (the standing factor)
account.email_fallback_granted / _revoked — the administrator's override door (the unverified-primary edge)
```

Adding a deliverable act is a one-string whitelist edit + a one-call
extension at the act site (the OCP extension).

Subscribers register through the account-console API
(`POST /api/op/account/webhooks`, account-held) — the URL, the
event set, the callback secret (the OP generates `oswh_<43
base64url>`; show once). The OP signs every attempt with the secret
using the Stripe posture:

```
Webhook-Signature: t=<unix_ms>,v1=<hex hmac-sha256 of "t.body" with the secret>
```

The body is JSON, the `Webhook-Signature` rides a FRESH timestamp on
every attempt (each attempt is its own signed statement — never
replayable past the timestamp tolerance). The default retry ladder is
`[0, 1s, 5s]` — bounded; exhaustion records a dead letter. The ladder
is configurable:

```
WEBHOOK_RETRY_DELAYS_MS=0,1000,5000,30000       # OPTIONAL, comma-separated ms
```

The delivery is fire-and-forget (`waitUntil` on the Worker) — the act
never blocks on the fan-out. Idempotency is on the receiver (the
envelope carries a stable `id`; the journal also records the
delivery's `attempts` + `lastStatus` + the body's SHA-256 digest for
audit).

**The dead-letter redelivery pass (edition 2, now built).** A dead
letter additionally stores its envelope body (the act's own no-secrets
projection), and the hourly scheduled workflow
(`identity-webhook-redelivery.yml`) calls the bearer-gated
`POST /api/op/webhooks/redeliver`. The pass is bounded by construction:
letters older than 15 minutes only, at most 100 per call, and ONE
redelivery attempt per letter ever — the pass stamps the letter whether
the attempt landed or not, so a persistently-down endpoint gets 3
in-band tries + 1 out-of-band, never a storm. The stored body re-signs
with a fresh timestamp (the subscriber dedupes by the envelope id); a
revoked subscription's letter and a body-less legacy letter retire
without a fetch.

Arming the pass (the operator's two acts, same value both sides):

```
npx wrangler secret put WEBHOOK_REDELIVERY_TOKEN --env identity
# + the same value as the WEBHOOK_REDELIVERY_TOKEN secret on the
#   cloudflare-identity-redelivery GitHub environment
```

Unset on either side: the endpoint answers 404 and the workflow skips
loudly (a warning, never a red failure on an unarmed deployment).

## The repo question

The identity service is a deployment profile of the smart monorepo
(`browser/server/auth/op/` plus its migrations and the account
console), deployed as the id instance: its own Worker, D1, domain,
secrets. The OP and the RPs are two ends of one contract; the
monorepo's CI proves both ends in one harness. The deploy gate above
gives the operational separation without losing that lockstep proof.

The extraction trigger: the first external operator needing to run or
audit the identity service standalone, or a maintainer split. Then it
is a planned extraction (the OP code into its own repository,
consuming the published platform-server kernel package, the
federation contract as the seam), never an improvisation. (Done:
TODO.identity-extract; the kernel's own extraction followed in
TODO.repos/01.)

## Downstream services

The standing rule: no service in the register keeps its own account list,
ever. Every service trusts the OP as an RP.

The onboarding checklist (the RAG service is the reference):

1. Register the client in the OP's registry (the bootstrap seed for the
   first deploy, then the admin-managed registry): its client_id, its
   exact-match redirect URIs, and its per-client claims policy — which
   claims the ID token carries for this client, with the role allowlist
   bounding what may be carried. Least claims by default.
2. The service validates ID tokens against the OP's JWKS inside the
   service — edge checks are UX, never the gate — and makes its own
   authorization decisions. The OP provides identity and coarse roles;
   the fine-grained "which document" policy never belongs in the OP.
3. The service states its degraded-mode behavior when the OP is
   unreachable.
4. It inherits the OP's offboarding semantics: a disabled account dies
   at the RP at the session lifetime; sensitive acts re-check.

The machine callers: the OP's machine cone carries two non-human client
classes on `client_credentials` — the DEVICE class (per-device
credentials for the SMART Measuring Instruments' twins, identity#35) and
the SERVICE class (the general caller — agent pipelines, MCP servers,
scheduled jobs): a confidential client with no redirect URIs, an
audience-bound token (`aud` is the declared called service, never just
the client id), and a scoped claim set (the registered allowlist,
narrowed per request, never exceeded). The claim contract and the
onboarding shape are the integration guide's §3/§9; machine tokens never
carry a user claim, and a machine acting on behalf of a user is the PAT
surface's exchange (TODO.identity-features/08), never a service token.

## The SSO home (the post-login launcher)

After sign-in at `/` the account lands on `/op/home`: one card per
service the account can enter, the account-console entry, and the admin
area entry for administrators. The cards come from the client
registry's launch metadata (migration 0011, the `launch_url`,
`launch_icon`, `launch_description`, `launch_visibility` columns on
`oidc_clients`; a client with no launch row never appears).

The visibility is computed per account: the role claims the OP would
emit for that account on that client (the per-client assignment through
the claims policy's allowlist, the same rule the token endpoint and the
consent page share). A non-empty set launches; an empty set never
renders a working launch. The `launch_visibility` column picks the
not-admitted posture: `roles` hides the card, `request` shows it with a
plain request-access state (the intake records `account.access_request`
on the audit chain; the registry's activity feed carries it), `open`
never gates (the service admits every signed-in account).

Manage the metadata on the client editor (`/op/admin/clients`) or the
registry API (`POST /api/op/clients` with the `launch` object; omit the
key to keep the stored card, pass `launch: null` to take the client off
the launcher). The bootstrap seed carries the same `launch` field per
entry. The icon names ride a small named set (`grid`, `monitor`,
`scale`, `flask`, `chat`, `external`); the write path refuses unknown
names.

The register's cards (the recommended starting posture; the admin's act
on the live registry, one console session):

| Service | Registry client id | Launch URL | Icon | Visibility |
|---|---|---|---|---|
| The platform hub | `oiml-smart-platform` | `https://platform.oimlsmart.org/api/auth/signin/oidc` | `grid` | `roles` |
| The demo hub | `oiml-smart-demo` | `https://demo.oimlsmart.org/api/auth/signin/oidc` | `monitor` | `roles` |
| The issuing authority instance | `oiml-smart-ia` | `https://ia.oimlsmart.org/api/auth/signin/oidc` | `scale` | `roles` |
| The test laboratory | `oiml-smart-tl` | `https://tl.oimlsmart.org/api/auth/signin/oidc` | `flask` | `request` |
| Ommisa | `oiml-ai` | `https://ai.oimlsmart.org/auth/login` | `chat` | `open` |

The launch URL is the service's own sign-in start (the platform
instances' RP start is `/api/auth/signin/oidc`; the assistant's is
`/auth/login`), so the live OP session lets the user straight in. Two further
registered clients carry no launch card by design: the device-grant
command-line clients `smart-cli` (The OIML SMART CLI) and
`oiml-ommisa` (Ommisa, the OIML Metrology Machine Intelligence
Standards Assistant) are secretless application-class rows with no
redirect and no launcher entry — their "entry" is the terminal's
device code and the approval page at `/op/device` (the registrations
are recorded in `notes/2026-09-26-smart-cli-registration.md`). The member
tier's self-enrollment (`/op/self-register`) admits a metrology
authority's own people by their registered domain: the attribution
upstream (Google/GitHub) proves a human before any email is sent, the
time-bound link proves the mailbox, and nothing is stored before the
verified click. The
client ids name the documented registry rows; if the live registry's
naming resolution (the wave-03 finding) lands differently, the same
metadata applies to the resolved rows.

The migration applies like every registry change: the deploy's
zero-pending guard aborts while 0011 is unapplied, so the operator
applies it first (`npx wrangler d1 migrations apply
oiml-smart-platform-identity --remote --config wrangler.toml --env
identity`), then the tag deploy proceeds (the wave-03 catch-up
pattern). Until the columns exist the launcher simply shows no cards;
the reads degrade honestly.

## Deployment portability (not tied to one edge provider)

The identity service is not single-vendor by construction:

- The Worker-safe doctrine: the shared server code uses WebCrypto only,
  no node built-ins; the same bundle runs in the edge runtime and Node.
- The store seam (server/store): two live backends today —
  D1 on the edge, SQLite on Node. Local development and the CI e2e
  identity legs run the Node+SQLite shape constantly, so the portable
  path is continuously proven, not theoretical.
- The keys are an env secret; the mailer swaps providers by URL (the
  edge email binding / a generic HTTPS provider / the honest console
  no-op).

Our own production choice of the edge platform is about anycast
latency, co-located data, and near-zero ops cost — a choice, not a
lock-in.

The portability wave, for operators who need sovereign deployment:

1. The packaged artifact: a container image (Node plus embedded SQLite;
   three envs — the issuer URL, the signing-key secret, the mail
   provider; one volume for the database), published to the container
   registry on the identity release tag.
2. The optional Postgres backend: the third store implementation, for
   operators whose operational habits sit on Postgres. Bounded by the
   seam; honestly not urgent at an account registry's size.
3. The portable-deployment runbook: envs, volumes, the reverse-proxy
   posture, the backup arrangement, the upgrade path.
4. The CI leg that proves the portable shape on every identity release:
   boot the container, run the identity e2e legs against it.

The hosted id.oimlsmart.org stays on the edge platform either way;
portability exists for the operators who need it.

## The platform walk accounts (the demonstration posture)

The platform's automated signed-in portal walk drives three ordinary
accounts on this service. They are provisioned through the canonical
paths (the identity administrator's invite, or an OP_ACCOUNT_SEED
declared entry) and carry no entitlement beyond their platform role:
the walk names them, any administrator can suspend all three in one
sweep, and nothing about their existence changes the service's security
posture.

| Email | Role | Org |
| --- | --- | --- |
| `walk.applicant@oimlsmart.org` | `applicant` | `mfr-acme` |
| `walk.ia@oimlsmart.org` | `ia_officer` | `EX1` |
| `walk.tl@oimlsmart.org` | `tl_operator` | `21` |

The three organizations are DEMONSTRATION rows on the registry: they
exist for claim binding and are excluded from every public listing by
the registry's own disabled state (`state: disabled` removes a row from
the join selector and from new join requests, while claim binding,
sessions, and memberships read the account's binding regardless of the
registry state). The row names carry the demonstration marker. Blefuscu
Central Laboratory (`21`) predates the posture and carries the marker
retroactively; new demonstration rows are created disabled, named with
the marker, and never given a participant reference.

**The sweep**: deactivate the three accounts from the registry console's
user surface (or `PUT /api/users/:id/active` with `active: false` per
account). The `walk.` name prefix is the selector.

**The bootstrap**: a seeded or re-invited account without a password
receives its one-time setup link by mail to the account's own address;
the deploy log carries only the fact, never the link.
