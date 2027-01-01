# Changelog

All notable changes to `ai-gateway-m8` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Execution (`T35e`)**: every execution route authenticates the service
  client (a digest compare against `AI_SERVICE_CLIENTS`) before the
  clock-skew and restore guards run. An anonymous, wrongly authenticated or
  out-of-scope request is answered `401 unauthorized` or `403
  forbidden_scope` without opening a database connection or reading the
  spool high-water file. The refusal codes are unchanged. An authenticated
  request under clock skew or a restore hold is refused as before.

### Changed

- **Dependencies (settings `SV10`)**: `fastapi-m8` floor `>=4.10.0`; the lock
  moves narrowly to `fastapi-m8` 4.10.0 and `auth-sdk-m8` 3.6.2 (both
  published). **Operator action required:**
  - an unknown key in the `AI_` (or any other settings) namespace now
    refuses startup. The gateway's own test keys, `AI_GATEWAY_TEST_*` and
    `AI_GATEWAY_LIVE_*`, are reserved and allowed;
  - a value that *contains* `changethis`, in any case and any field, nested
    values included, refuses startup. This is auth-sdk-m8's rule, and it
    replaces the gateway's exact-match check on `AI_*` fields;
  - two secret settings with the same value refuse startup in every
    environment, not only under `production`/strict. This is auth-sdk-m8's
    rule, and it replaces the gateway's own check;
  - plain `http://` to a dotted host, such as `INTROSPECTION_URL`, needs
    `ALLOW_INTERNAL_HTTP=true`. A single-label service name or `localhost`
    does not, and the production stacks already set it;
  - `ALLOWED_HOSTS` is required under `production` (fastapi-m8 4.10). The
    four production templates already set it.
- **Settings**: `secret_fields` lists each secret once. `SECRET_KEY`,
  `PRIVATE_API_SECRET`, `EVENT_SIGNING_KEY` and the health and metrics
  credentials are inherited; the duplicate entries made auth-sdk-m8 report
  "`SECRET_KEY` reuses the value of `SECRET_KEY`".
- **Tests**: auth-sdk-m8's settings audit runs over the class
  (`tests/test_settings_audit.py`). The vector and environment audits pass.
  The classification of the gateway's own fields is pending: fastapi-m8 does
  not re-export the validation-class markers yet, and service code may not
  import auth-sdk-m8.

- **Compose**: the four stacks pin `tepochtli/fa-auth-m8:2.5.2`,
  published and read back 2026-12-17. It carries `D-X13-3`
  ([fa-auth-m8#161](https://github.com/mano8/fa-auth-m8/issues/161)): a
  cancelled or failed provider sign-in, such as a cancelled Google consent,
  returns to the client's `#auth_error` instead of stopping on a `422`. No
  migration and no settings key.

## [0.3.0] - 2026-12-13

The merged `T35a`–`T35c` hardening, the `fa-auth-m8` 2.4.0, 2.5.0 and 2.5.1
cascades, and the `fastapi-m8` 4.8.1 / `auth-sdk-m8` 3.4.1 floor move.
Migration `0002` is a trigger-body replacement with no table or data change.

### Security

- **The stacks trust only their own proxy** (the `fa-auth-m8` 2.4.0 cascade).
  Traefik now has the fixed address `10.249.0.2` on `app_net` (subnet
  `10.249.0.0/24`, dynamic addresses from `10.249.0.128/25`), and each
  `auth.env.example` sets `TRUSTED_PROXY_IPS=10.249.0.2/32`. The issuer's
  default, `172.16.0.0/12`, trusts every Docker bridge, so a sibling container
  could forge `X-Forwarded-For` for a fresh per-IP login budget. An operator's
  real `auth.env` needs the line: without it, the issuer does not trust
  Traefik's new address and every client shares one login budget.
- **The web app refuses the scheduler's run-mode** (`T35c`): with
  `AI_RUN_MODE=scheduler` it now exits at start with `RunModeError`. Before,
  it booted and failed later: credential writes raised and OCR was refused
  before send. The scheduler and `ai-migrate` still set it. An operator who
  set it in an env file shared with the web service must remove it.
- **`m8_db` and `redis_cache` hold no capability** (`T35c`): in the four
  runnable stacks both now drop every capability, with `no-new-privileges`,
  and start as non-root uids (`70:70` and `1000:1000`). Before, they kept
  Docker's default capabilities, `NET_RAW` included, on `data_net`, whose
  traffic is plain, and `redis-server` ran as root. No volume change is
  needed. The compose policy test now holds this for every service of every
  stack.

### Added

- **A refused provider key is visible** (`T35b`): an execution answered
  `401` or `403` now carries `auth_failure: true` on its `execution` audit
  line, and a credentialed one increments
  `ai_credential_auth_failures_total{provider_type,scope_type}`. Alert on it,
  then run `:validate` (README, *Refused provider keys*). No credential state
  changes: `auth_failure_count` still moves only on `:validate`. No schema
  change.

### Changed

- **Migration `0002_execution_resolution_frozen`** (`T35a`): the
  `ai_execution_transition` trigger now also refuses a change to
  `resolved_credential_id`, `resolved_profile_id`, `execution_identity` and
  `embedding_space_id` once set, and to `data_class` from `pending` on (the
  OCR `spooled → pending` CAS still records the dispatch context's class).
  Before, only the code kept them; the runtime role could rewrite them. A
  `CREATE OR REPLACE FUNCTION` only, with no table or data change: a `0.2.0`
  database upgrades in place through `ai-migrate`, and the downgrade restores
  the `0001_initial` body.
- **Compose**: the four stacks pin `tepochtli/fa-auth-m8:2.5.1` (published
  and read back 2026-12-15: a password over 72 bytes answers `422`, not `500`,
  and no `422` repeats the refused value; no migration). `2.5.0`, the OAuth
  release, and `2.4.0`, the account-security release that brought the proxy
  trust above, precede it.
- **Dependencies**: `fastapi-m8` floor `>=4.8.0`; the lock moves narrowly to
  `fastapi-m8` 4.8.0 and `auth-sdk-m8` 3.4.0 (both published and read back
  2026-12-08). Through them the token's `full_name` and `avatar` are
  normalized (an `avatar: ""` becomes `None`) and provider ids are an open
  set. No code change for this move.
- **Dependencies, 2026-12-15:** `fastapi-m8` floor `>=4.8.1`; the lock moves
  narrowly to `fastapi-m8` 4.8.1 and `auth-sdk-m8` 3.4.1 (both published and
  read back 2026-12-15), with every new hash equal to PyPI's. Through them a
  settings error no longer prints configuration values: `CommonSettings`
  sets `hide_input_in_errors=True`, and the gateway's `Settings` inherits it.
  No code change for this move.
- **Env templates** (key names only): each `auth.env.example` now carries
  every setting the `fa-auth-m8` templates document, the added ones
  commented. Secrets appear only in their `<FIELD>_FILE` form, as the rest of
  the file does. `ai_gateway/.env.example` and `postgres_m8/gateway.env.example`
  gain the gateway settings the other templates already document
  (`STRICT_PRODUCTION_MODE`, `ALLOWED_HOSTS`, `ALLOW_INTERNAL_HTTP`, and in the
  package template `INTERNAL_CLIENT_ID`, `API_KEY_INTROSPECTION_ENABLED` and
  `HEALTH_DETAIL_CREDENTIAL_FILE`), commented.

## [0.2.0] - 2026-12-07

### Added

- **The release verifies its own signature and provenance** (`T34f`):
  `docker-publish.yaml` pushes the image by digest with no tag, signs and
  attests it, then runs `cosign verify` (this repository's publish workflow
  at the released tag ref) and `gh attestation verify` (the same signer
  workflow) on that digest. Only then are the release tags added, and each
  is read back as that digest. A failed verification fails the release.
  A repository test holds the order and the pinned identity.
- **External provider destination allowlist** (`T34e`, the §12 decision
  R-3): `AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS`, a comma list of literal
  lower-case host names (two labels or more; no address, port or wildcard),
  or `none` for no external provider. It is the external counterpart of
  `AI_PROVIDER_ALLOWED_INTERNAL_HOSTS`. **It is required under production
  and strict mode**, where an unset value refuses boot. Unset elsewhere, it
  restricts no host. An `external` provider whose host is not listed is
  refused on `POST` and `PATCH` (`422`) and again before every call, with
  the existing destination error, and no request is sent. A refused write is
  audited as `provider.destination_refused` in its own transaction. The row
  records the boundary, the reason and the parsed host and port, never the
  URL. A stored external provider whose host the list no longer names does
  not refuse boot: start-up sets `ai_external_providers_unlisted` (a count,
  no label) and logs the provider ids. A new or repointed external
  provider, every global binding create, update or delete, and every
  refused destination raise an alert after the commit:
  `ai_destination_alerts{event}` and a warning on the `ai_gateway.alerts`
  logger. The four compose stacks list `api.example.com`, the security
  suite's documentation-domain provider. `vault_prod_template` sets `none`.
  No schema change.
- **Installation copies** (`T34d`): `python -m ai_gateway.installation
  clone-init --confirm-source <recorded id> --source-receipt-kid <kid|none>
  [--dry-run]`, run as the schema owner on a copied `ai_db` configured with
  a new `AI_DEPLOYMENT_ID`, a new KEK (or transit key and AppRole) and a new
  receipt seed. It refuses unless the configured id is new and the source is
  confirmed, while a scheduler lease is live, and while a configured KEK
  wrapped a copied row or the receipt `kid` is the source's. In one audited
  transaction, every copied version takes the D-43 (l) material-loss
  transition (reason `clone_init`) and has its envelope and fingerprint
  cleared. Every artifact row is parked as `manual_cleanup_required
  (material_lost)`, and every credential not `deleted` becomes
  `reprovision_required`. In-flight executions, spool reservations,
  job-context replay rows, the restore state and the scheduler leases are
  cleared. `ai_installation` records `cloned_from`, the source's KEK
  fingerprints and receipt `kid`, then the new id. Vault KV and the sweeper
  stay inside the new id's namespace and file prefix. Prestart and the web
  start-up then refuse a clone configured with its source's KEK or receipt
  `kid`. No schema change.
- **Service-client secret overlap** (`T34c`): an `AI_SERVICE_CLIENTS`
  client's `secret` is one `sha256$<salt>$<digest>` encoding, or, during a
  rotation, a list of two (the old and the new); either secret
  authenticates. Boot refuses more than two, an empty list, a repeated
  digest and a plaintext entry. A start-up report logs the clients holding
  two digests and sets `ai_service_clients_rotating`, a count with no label
  (S-11). `SECURITY.md` *Key rotation: service-client secrets* is now the
  overlap runbook, with no `401` window; a secret that may have leaked is
  still replaced outright. `.env.example` and the stack templates document
  the list form.
- **KEK-loss recovery** (`T34b`): `python -m ai_gateway.credentials
  material-lost (--kek-generation <v> | --transit-version <n>) --confirm
  <AI_DEPLOYMENT_ID> [--dry-run]`, run from `ai-migrate`'s environment with
  every gateway and scheduler process stopped, and only when the KEK backup
  cannot be restored. It refuses while a scheduler lease is live, without
  the confirmation, for an unknown generation and for one the configured KEK
  still opens (a transit version is verified against Vault). In one audited
  transaction, every version under the generation takes the D-43 (l)
  material-loss transition, with reason `kek_lost`. Its artifacts are
  parked, a lost current version makes its credential
  `reprovision_required`, and the `credential_material_lost` alert fires.
  The command prints counts only and is idempotent. No schema change.
  Versions whose material is lost are ignored by the start-up coverage
  check, `generations` and `rewrap`, so the replicas start once the loss
  is recorded. The command and the `vault` KV reconciler share one
  material-loss transition (`credentials/material_loss.py`).
- The `vault` KV credential backend (`T24`, C-05, C-06, D-43):
  `AI_CREDENTIAL_STORAGE_BACKEND=vault` is served.
  - **Storage.** One Vault KV v2 path per credential version,
    `<AI_VAULT_KV_PATH_PREFIX>/<AI_DEPLOYMENT_ID>/<credential_id>/v<version>`,
    written once with `cas = 0`; `ai_db` keeps the path and the fingerprint
    only. The payload binds the installation, credential, version,
    `prepare_id`, provider and scope, and every read checks them against the
    recorded row (`credential_unavailable` otherwise). Boot and `/health`
    refuse a KV mount that sets `delete_version_after`.
  - **Writes.** Creates and rotations run C-06's prepare → write → commit in
    two committed transactions around the KV write. A lost answer is resolved
    by reading the path back; foreign material burns its version and the
    write restarts with the next number; a second write while one is prepared
    is `409`.
  - **Recovery and reconciliation.** The scheduler's `credentials` job (now
    every 300 s) rolls back versions still prepared after
    `AI_CREDENTIAL_PREPARE_GRACE_SECONDS`, scans only the installation's
    namespace, deletes strays and destroyed material that came back, raises
    `next_version` above every surviving path, sends orphan paths through the
    D-43 provider workflow (never a plain delete), and marks committed
    material whose path vanished `material_lost_at`, parking every
    referencing artifact as `manual_cleanup_required (material_lost)`.
    Destruction issues the path's metadata delete once nothing needs it.
  - **Restore.** The restore job's external step is the namespace scan and
    completes only after a settled scan begun past
    `AI_VAULT_QUIESCENCE_SECONDS`; `restore reconcile --vault` runs one
    audited scan after a Vault-side restore (exit `0` settled, `1` rerun,
    `2` on a database backend).
  - **Schema.** The D-43 trigger allows `uploading`/`active` →
    `manual_cleanup_required` with reason `material_lost` (transition (l)).
  - **Metrics.** `ai_credential_material_lost` and
    `ai_vault_orphan_paths{state}`.
  - **Settings.** `AI_VAULT_KV_MOUNT` and `AI_VAULT_KV_PATH_PREFIX` must be
    plain slash-separated segments; the web service needs the fingerprint key
    on this backend too.
  - **Policy.** The documented AppRole policy (`vault_kv_m8`'s bootstrap and
    `vault_prod_template`) drops `update` on data and adds `read` on the
    mount `config`: Vault itself refuses to rewrite a path.
  - **Tests.** A KV v2 stub under the real `hvac` client; the crash, retry,
    rotation, restore, orphan, namespace and material-loss rows; and
    `tests/live/test_vault_kv_stack.py` against a running `vault_kv_m8`.
- Deployment examples (`T87`): gateway-only compose stacks under
  `docker_compose/`.
  - **The stacks.** `postgres_m8` (development), `encrypted_db_m8`
    (production; `database` backend, local KEK, optional local Ollama on
    `ai_net`), `vault_transit_m8` (production; `vault_transit` KEK on a
    learning-only TLS Vault with an AppRole), `vault_kv_m8` (the `vault` KV
    backend on the same learning Vault) and the `vault_prod_template`
    reference for an external Vault.
  - **What each runnable stack runs.** The web service, `ai_gateway_scheduler`
    and the `ai-migrate` one-shot built from this repository, their own
    PostgreSQL, the issuer as one `PRIVATE_API_CONSUMERS` row, and a Traefik
    front. Traefik blocks the execution, internal and diagnostic prefixes and
    strips the internal headers.
  - **The issuer.** Every stack pins `tepochtli/fa-auth-m8:2.3.0`, and its
    `auth.env.example` documents the issuer's own two-secret rotation of
    `PRIVATE_API_CONSUMERS`.
  - **`init.sh`.** It generates every missing secret once, inside the gateway
    image, with no network: `AI_DEPLOYMENT_ID` (never regenerated), the keys,
    the receipt seed, the test issuer, the service clients, the database roles'
    passwords and the TLS material.
  - **The policy test.** `tests/test_compose_policy.py` asserts the hardening,
    the per-service secret list of D-42, the `ai_spool` volume and its sizing
    rule, Alembic only in `ai-migrate`, the ratified first-deployment values
    and self-containment.
  - **The live check.** `tests/live/test_vault_transit_stack.py` runs the
    `vault_transit` KEK against a running `vault_transit_m8`.
  - **Test-only dependency.** `PyYAML` joins `requirements_dev.txt`.
- Settings (`T15`): every C-14 key typed, with defaults for the technical
  bounds, and boot refusals for every contradiction the settings can see —
  backend and KEK combinations, unsafe or reused key files, placeholders,
  reused secrets under production, malformed service clients (plaintext
  secrets, unknown scopes, issuers without keys, a `kid` its key does not
  derive, a key under two clients), a policy that widens `restricted`, an
  implicit `AI_USER_BYOK_ENABLED` under production, API-key introspection,
  OCR without its receipt key and spool, receipt-key conflicts, TTL, timeout
  and skew ordering, and malformed host or port lists. Keys are read once from
  mode-checked files and never shown in `repr`. Boot errors list field names
  and messages, never the input values.
- `{API_PREFIX}/meta` is the fleet shape plus a `gateway` block (installation
  id, user-BYOK flag, context TTLs, policy hash, capabilities, storage backend,
  key generations).
- `/health` checks the application–database clock skew; above the bound it is
  degraded and execution routes answer the typed `503 clock_skew_exceeded`.
- Typed `AiError` answers for execution-route refusals, with an opaque request
  id and `Retry-After`.
- Start-up refusal of an OCR spool that is not on a local filesystem or whose
  locks do not exclude another process.
- The initial schema (`T16`, revision `0001_initial`): installation identity,
  restore state, scheduler lease and epoch sequence; providers, models,
  profiles with immutable revisions and bindings (`NULLS NOT DISTINCT` per
  scope); credentials and their versions; job-context redemption, usage, rate
  windows, client occupancy and spool capacity; executions; remote
  artifacts; credential and admin audit trails. Triggers enforce the D-24
  and D-43 transition tables, frozen endpoints and model identities,
  credential ownership, monotonic version numbers, set-once lifecycle stamps
  and the material-destruction preconditions; the runtime role gets DML only
  (audit insert/read only, installation read only).
- Provider destination guard (`T19`, `ai_gateway/core/ssrf.py`): a static
  write-time pass and a resolved call-time pass over every A/AAAA answer,
  with the D-20 precedence (always-blocked classes before the allowlist,
  `is_global` for external providers, IPv4-mapped normalisation, local
  exemptions scoped to an allowlisted name and port, HTTPS for external
  providers under production, port allowlist, no userinfo, IDNA compare).
- `python -m ai_gateway.installation init`, run by `ai-migrate`, records the
  installation id once; web and scheduler refuse to start against another id
  or none.
- Auth dependencies (`T17`): `CurrentReader`, `CurrentWriter`,
  `CurrentAdmin`, `CurrentSuperuser` and `require_superuser` on the
  fresh-revocation path. The execution guard authenticates the service client
  through `fastapi-m8`'s guard with the route's `execute:` scope, and verifies
  `X-AI-Job-Context` against the issuer's registered keys, the presenting
  client (`azp`), the route's capability and the recorded installation
  (`aud`). `redeem_job_context` counts `(iss, jti)` once, atomically, with
  `exp` asserted on the database clock. Refusals are typed `AiError` answers.
- The superuser registry (`T18`) under `v1/admin`: providers (static
  destination check, boundary fixed, endpoint frozen at first use), models
  (derived C-07 `execution_identity`, identity frozen and capabilities
  shrink-only from the first reservation), profiles with immutable revisions,
  and global bindings. Every write is audited in `ai_admin_audit`, and each
  row is logged as an `ai_gateway.audit` event once the change commits.
- The credential-store contract (`T21`, `ai_gateway/credentials/store.py`):
  `store`, `replace`, `resolve_for_execution` (the recorded, current version
  of an active credential only), `resolve_for_cleanup` (retired versions
  too), `delete`, `destroy`, `rewrap`, `refingerprint`, `generations` and
  `health`. The plaintext is a `ResolvedSecret`: redacted when shown, wiped
  when its block ends. One contract test suite runs against every backend.
- `DatabaseCredentialStore` with the `local` KEK (`T22`): an AES-256-GCM
  envelope per version, with a fresh data key wrapped under the KEK file and
  both bound to the C-05 row context; scope-bound HMAC fingerprints;
  resolution bounded by `AI_CREDENTIAL_RESOLVE_TIMEOUT_SECONDS`; logical
  delete; destruction that keeps the tombstone; `rewrap` and `refingerprint`.
  `python -m ai_gateway.credentials generations|rewrap|refingerprint
  [--verify]` runs the D-23 rotation steps and audits each change.
- Credentials per scope (`T20`) at `v1/admin/credentials`,
  `v1/tenants/{tenant_id}/credentials` and `v1/me/credentials`: create, list,
  get, update (name, incident-listing consent), logical delete, `:rotate`,
  `:disable`, `:enable`, `:reconfirm` and `remote-artifacts`. Scopes come from
  the route and the token only (D-05, A-1). A foreign or missing id answers
  one `404`. A same-scope duplicate key is `409`. The per-scope cap holds
  under concurrency, and creates and rotations are rate-limited per `sub`.
  Bindings follow their credential's status, and every transition is
  audited in `ai_credential_audit`. The superuser's `v1/admin/user-credentials`
  stop lists, disables and deletes user keys only (A-2).
- Tenant and user bindings (`T20a`) at `v1/tenants/{tenant_id}/bindings` and
  `v1/me/bindings`, with the same rules as global bindings. A credential the
  scope does not hold answers one `422`. While BYOK is off, user binding
  writes answer `403`.
- C-04 resolution (`controllers/resolution.py`), for the reservation to call:
  user → tenant → global from the signed claims; an unavailable credential
  fails closed unless the owner set `fall_through`, which is audited; D-08,
  the `rerank` local-only rule, `allowed_boundaries` and the restricted-OCR
  restore residual on the resolved candidate, each refusal final. The
  embedding space is derived from the resolved model and profile revision.
- `/health` reports the user bindings held unavailable while
  `AI_USER_BYOK_ENABLED` is false (degraded while any exist).
- The `vault_transit` KEK provider (`T23`). `hvac` runs on a dedicated
  session with `trust_env=False`, TLS verification always on and redirects
  refused. Authentication is `token_file` (re-read on a `403`) or `approle`
  (a new login before 80 % of the lease, and once on a `403`). Data keys are
  wrapped by `transit/encrypt` and unwrapped by `transit/decrypt`, with the
  version's AAD as associated data. Generations are labelled `transit-v<n>`,
  and `rewrap` decrypts and encrypts under the latest version. The health
  probe is `lookup-self` plus an encrypt → decrypt round trip, never a
  metadata read. `database` + `vault_transit` deployments are now served.
- `/health` reports the credential store (KEK probe). The web and scheduler
  refuse to start while a stored version needs a KEK or fingerprint-key
  generation the replica does not hold.
- Published profiles at `v1/profiles` for reader JWTs and `profiles:read`
  service clients: keys, capability, revision, dimensions,
  `embedding_space_id`, `ocr_execution_identity` and `identity_assurance`;
  never a credential or `base_url`.
- The hardened provider client (`T26`, `ai_gateway/providers/`): one
  `httpx.AsyncClient` per provider call with redirects refused,
  `trust_env=False` on the client and its transport, TLS verification on and
  no connection retries; the destination guard on every request; fixed,
  URL-encoded routes; the credential in its validated header only; request
  and response caps (raw and decoded), a JSON depth cap and the call's total
  deadline; dispatch progress recorded before the first request byte; a
  per-provider breaker fed by transport failures, timeouts and `5xx` only;
  `429` cooldowns from a bounded `Retry-After` on the database clock; closed
  `ProviderFailure`s that keep no provider text. The adapter protocol and the
  shared output validator (embeddings, rerank hits, OCR pages).
- `AiError` answers carry the provider status class and closed
  `provider_metadata` when a provider call failed.
- The execution core (`T27`, `ai_gateway/execution/`): `ExecutionService.run`
  follows the D-24 sequence — the reservation transaction (C-04/D-08
  resolution, first-use stamps with the identity re-read after them, the
  identity pin, the `jti` redemption, admission units per signed scope, one
  rate-window admission per principal, the client's occupancy slot, the
  `pending` row recording the resolved provider, boundary, model, profile
  revision, credential version and context `exp`); the material fetch of
  exactly the recorded version; the marker re-validating everything
  recorded before any provider I/O; the adapter call under the stored
  absolute deadline; one compare-and-set settlement from the recorded scopes
  and budget day. Jobs for embedding, rerank and structured output fix their
  admission units before dispatch and validate every answer. Sweepers settle
  expired `pending` rows as `abandoned` and stale `dispatching` rows as
  `charged_uncertain`.
- Under `production`/strict the settings refuse to boot without the three
  daily budgets, the rate limit and the in-flight cap.
- The Ollama adapter (`T28`): `POST /api/embed` (`truncate: false`), `POST
  /api/chat` with the request's JSON schema as `format`, `num_predict` set to
  the reserved output cap and `temperature: 0`, and `GET /api/tags` as the
  probe. Registering or renaming an Ollama model reads its listed digest into
  `model_revision` with `identity_assurance = provider_digest` (an unlisted
  model is `422`, an unreachable provider `503`); `DigestReader.recheck`
  flags and audits a model whose digest changed or vanished, and flagged
  models are never reserved or dispatched.
- An embedding of the wrong dimension is audited against the model
  (`model.incident`).
- The OpenAI-compatible adapter (`T30`): `/v1/embeddings` (vectors put back
  in input order only when `data[].index` is exactly `0 … n-1`),
  `/v1/chat/completions` with a `json_schema` response format, `max_tokens`
  at the reserved cap and `temperature: 0` (a refusal is rejected),
  `/v1/rerank` in the Jina/Cohere shape, and `/v1/models` as the probe.
- The Mistral adapter (`T29`): embeddings and structured output in the
  OpenAI shape, and OCR via `/v1/ocr` with the reserved page list,
  `include_image_base64: false` and `include_blocks: false` — inline as a
  data URL below `AI_OCR_UPLOAD_INLINE_THRESHOLD_BYTES` for a PDF or image,
  otherwise uploaded to `/v1/files` (`purpose=ocr`, `visibility=user`, an
  `expiry`, the gateway's own file name and media type). The answer's
  `purpose`, `visibility` and `expires_at` are checked before the file is
  read; a mismatch deletes it and fails the call.
- `POST …/credentials/{id}:validate` (`T25`) in every scope: a provider
  probe with the current version through the D-20 client; `401`/`403`
  counts, three in a row is `invalid`, a success resets the count in the same
  statement, anything else is `inconclusive`; audited
  (`credential.validate`) and rate-limited with the other credential writes.
- The execution routes (`T31`): `v1/execute/embed`, `rerank` and
  `structured-output` with bodies counted and capped while read and the D-24
  input bounds; structured-output schemas accepted only in a closed dialect
  (the D-18 keywords and local `#/$defs` references) and every output
  validated against them; `v1/execute/ocr` (phase 1: a streaming two-part
  multipart reader, the `receiving` row with its admissions, spool slot and
  capacity reservation, the D-45 spool receiver, and the size, digest and
  options-hash checks) and `v1/execute/ocr/{spool_id}:dispatch` (the spool
  read under its lock); the OCR family only with `ocr` enabled. The
  execution routes document the `ServiceClient` scheme.
- The sweepers (`T32`, `ai_gateway/execution/sweepers.py`): expired
  `ai_job_context_use` rows; `receiving` past its lease and `spooled` past
  its TTL settled `abandoned`; terminal `cleanup_pending` rows through the
  D-45 cleaner; orphaned spool and lock files collected under `LOCK_EX`;
  `python -m ai_gateway.execution spool repair` (audited). Metrics
  `ai_job_contexts_total{event}` and `ai_reservations_settled_total{outcome}`.
- Metrics, audit lines and retention (`T33`): the remaining C-13 collectors
  (`ai_requests_total`, `ai_request_duration_seconds`,
  `ai_provider_errors_total`, `ai_ocr_pages_total`,
  `ai_embedding_inputs_total`, `ai_tokens_total`,
  `ai_credential_resolution_total`, `ai_quota_rejections_total`,
  `ai_breaker_state`, `ai_credential_throttled_total`,
  `ai_audit_table_bytes`, `ai_scheduler_lease_epoch`) behind a label
  allowlist test; every settlement logs one structured `execution` audit
  line (ids, units, status). `ai_gateway/execution/retention.py`: the
  positive eligibility predicate for `ai_execution`, `ai_usage` day
  retention, and `python -m ai_gateway.execution execution reconcile`
  (audited). `GET {API_PREFIX}/v1/usage` for tenant admins and the
  superuser (aggregates only). `python -m ai_gateway.audit_prune --before
  <date> --operator <name>`, owner role only, writes its own summary row.
- The scheduler run-mode (`T33a`, D-42, `python -m ai_gateway.scheduler`):
  one `ai_scheduler_lease` row per job, acquired with a fresh 128-bit token
  and `epoch + 1` only once expired, renewed only while held; every job's
  statements carry the fence (`epoch`, `holder_token`, `lease_until > now()`,
  read `FOR SHARE`), and the remote-artifact jobs that reach a provider take
  per-item claims (`claim_epoch`, `claim_holder_token`, `claim_until`). Each
  job runs once per interval across replicas (`last_success_at`, stamped
  under the fence). Jobs: settlement, context sweep, spool (D-45 cleaner,
  restore-mode release, orphans, the restore high-water), remote artifacts
  (D-43 (c)–(k), the platform sweep, the gauge), restore steps, rate-window
  pruning, the locked occupancy-counter repair, the Ollama digest re-check,
  material destruction of retired credential versions (audited
  `credential.material_destroyed`) and retention. `--healthcheck` reads a
  heartbeat file; `/health` gains a `scheduler` check that degrades when a
  job never succeeded or is late. The scheduler runs the web run-mode's
  start-up checks first, as `AI_RUN_MODE=scheduler`, which neither requires
  nor reads the fingerprint key or the OCR receipt seed.
- Restore detection and reconciliation (`T33a`): the scheduler writes
  `nextval('ai_db_epoch')` to `/spool/.state/db-highwater`; a database behind
  it refuses execution with `503 restore_detected` (route guard and
  reservation). `python -m ai_gateway.restore reconcile` enters the state
  machine with the fail-closed reset (every provider disabled, every active
  credential `reconfirm_required`, every `fall_through` binding `fail`), a
  replay hold of the context TTL plus skew and a budget hold until the next
  UTC day; the scheduler takes replay safety, external reconciliation (spool
  restore mode, the provider-file residual entry) and the security report in
  order; `ratify --evidence` resumes execution and re-baselines the
  high-water. Every step is audited; entry and ratification also go to
  `/spool/.state/restore-events`.
- `ai_scheduler_lease.last_success_at` (`0001_initial`, unreleased).
- `ai_execution.ocr_options` and `expected_execution_identity`, recorded at
  `spooled` and frozen after `receiving` (`0001_initial`, unreleased).
- `OcrJob` and the `:dispatch` reservation: `spooled → pending` under the
  D-44 spool binding, budget units reserved, the slot taken at `receiving`
  carried.
- The signed OCR receipt (`m8.ai.ocr-receipt.v1`) on every `ok` OCR
  execution, over `SHA-256(JCS(OcrResult))`.
- The OCR digests are the `ai-sdk-m8` C-01 definitions (`T14a`):
  `execution.ocr.options_hash` is `ocr_options_hash`, and
  `execution.receipts.result_sha256` calls `ocr_result_sha256`, so
  media-service and the media worker recompute exactly what the gateway
  checks and signs. `receipts.jcs` is the SDK's `canonicalize` under the
  32-level response depth cap. A test pins both digests to the SDK's
  shipped known-answer vectors.
- D-43 remote artifacts: the upload intent committed with
  `first_byte_sent_at` before the first upload byte, the remote id recorded
  before use, deletion in the adapter's `finally`, and the scheduler's
  transitions (`ArtifactScheduler`) under the recorded credential version
  only; `ai_remote_artifacts{status}`; `python -m ai_gateway.execution
  remote-artifact accept-residual`.
- `SECURITY.md` is the completed threat model (`T34`): assets, trust
  boundaries, a threat table (compromised worker, stolen Redis job, `ai_db`
  dump, leaked configuration, Vault outage, malicious provider, document
  and superuser input, a second replica, gateway compromise, binding
  repoint), the stated residuals, the ASVS 5.0 and LLM Top 10 maps, and the
  key-generation, rotation, KEK backup and loss, restore, remote-artifact,
  spool-repair, offboarding and audit-prune runbooks. Every control cites
  its tests; `tests/test_security_doc.py` fails on a citation that names no
  test and on a control section that cites none and names no other proof.
  Brought up to date with `T87` and `T88`: a *Deployment examples* control
  that cites the compose policy tests, a map of the live suite's rows, and
  corrected asset rows (the KEK and AppRole on `ai-migrate`, both role
  passwords on `db-init`). It now also states `ALLOW_INTERNAL_HTTP`, the
  strict X.509 requirement on an operator's Vault certificate, and the test
  client that must be removed before real use. The stacks build the gateway
  from source; only a production deployment pins a release.

### Changed

- Requires `fastapi-m8>=4.7.0,<5.0.0` and
  `ai-sdk-m8[jobcontext]>=0.3.0,<0.4.0`. The production lock pins
  `fastapi-m8` 4.7.0, `auth-sdk-m8` 3.3.0 and `ai-sdk-m8[jobcontext]` 0.3.1.
  `auth-sdk-m8` 3.3.0 holds up to two digests per client id
  (`MAX_DIGESTS_PER_CLIENT`), which the service-client secret overlap
  needs. Tests cover `fastapi-m8`'s service-client guard over the gateway's
  `AI_SERVICE_CLIENTS` registry, and check that the lock satisfies both
  floors. `SCAFFOLD.md`'s platform pin follows.
- The test suite runs against PostgreSQL (CI starts a service container).
- Execution routes live under `v1/execute`, the `ai-sdk-m8` route table's
  prefix. The test environment registers real service clients and issuer
  keys.
- `cryptography>=48.0.1` is a direct requirement (the envelope uses it); the
  lock is unchanged except for that annotation.
- `restore reconcile --vault` exits `2` on a deployment that does not use
  the `vault` KV backend.
- `ai_gateway/scheduler.py`, which refused to run, is now the
  `ai_gateway.scheduler` package; the command is unchanged.
- `hvac>=2.3.0` is a direct requirement. The lock adds `hvac` 2.4.0,
  `requests` 2.34.2, `urllib3` 2.8.0 and `charset-normalizer` 3.5.2, and
  moves `certifi` 2026.7.22 → 2026.10.19 (PYSEC-2026-4320) with a narrow
  `--upgrade-package certifi`; no other pin moved.
- Management routes live under `v1` (`v1/admin`, `v1/profiles`), the
  `ai-sdk-m8` route table's paths, instead of `/manage`.
- The route walk also refuses any unexpected query parameter, which is how
  an annotation FastAPI cannot resolve would show itself.
- The route walk in the tests uses `fastapi.routing.iter_route_contexts`,
  because FastAPI 0.143 no longer flattens included routers into
  `app.routes`. The earlier execution-route check was vacuous.
- The Docker publish workflow attests the pushed digest's build provenance
  with `actions/attest-build-provenance` (also pushed to the registry), so
  `gh attestation verify` can check a release image; until now its
  `attestations: write` permission was unused.
- The lock moves `dnspython` 2.9.0 → 2.9.2 (CVE-2026-128089) and
  `opentelemetry-api` 1.45.1 → 1.45.3 (CVE-2026-126360) with a narrow
  `--upgrade-package`; no other pin moved.
- Module structure, for Codacy's size limits (no behaviour change). The
  scheduler's D-43 jobs move from `execution/artifacts.py` to
  `execution/artifact_jobs.py` (`ArtifactCleanup`, `ArtifactPolicy`,
  `accept_residual`) and `execution/artifact_scheduler.py`
  (`ArtifactScheduler`). The bounded answer reader moves to
  `providers/response_body.py` and the upload framing to
  `providers/upload.py`, both still re-exported by `providers/http.py`. The
  published profile view moves to `controllers/published_profiles.py` and
  the setting parsers to `core/setting_parsers.py`. `VaultAccess` takes
  `auth_files=VaultAuthFiles(...)`, `ExecutionService` takes
  `rules=ExecutionRules(...)` and `ocr=OcrIdentity(...)`, and
  `ProviderHttpClient.request` takes `content=RequestContent(...)`.

### Fixed

- **The gateway's own metrics reach `/metrics`.** Every C-13 collector
  (`ai_requests` through `ai_service_clients_rotating`, and
  `ai_job_contexts`, `ai_reservations_settled`, `ai_remote_artifacts`) was
  registered on prometheus_client's default registry, while `/metrics`
  renders fastapi-m8's `REGISTRY`, so none was ever scraped. They now
  register on `fastapi_m8.REGISTRY`, and `tests/test_metrics.py` requires
  every allowlisted family in the rendered exposition. Found by the
  security-tests-m8 live row `o08` (T34c).

### Documentation

- `SECURITY.md` (`T34e`): *Malicious superuser input* is restated. Adding a
  destination now needs access to the deployment's configuration, not only
  a session. *Server-side request forgery and outbound egress* states the
  external host rule and what happens to a provider whose host was dropped.
  *Logging, metrics and error disclosure* states the destination alerts.
  Each cites its tests.
- `SECURITY.md`: an *Installation copies: `clone-init` (T34d)* control
  section with its tests. *Installation identity and copies* is the
  `clone-init` runbook instead of "a copy that keeps running beside its
  source is not supported". *Restore* states that `clone-init` is not a
  restore.
- `SECURITY.md`: a *KEK-loss recovery (T34b)* control section with its
  tests. *KEK backup and loss* states the procedure instead of "no supported
  recovery"; restoring the KEK backup stays the first remedy.
- `SECURITY.md` (`T34`, `doctools-m8` amendment A2 as revised and its `T42`
  decisions): the D-47 section states that broker-declared values reach the
  sandbox only as non-authoritative `params`, that the receipt never enters
  the sandbox, that a final envelope's `ocr_execution` equals the receipt's
  four signed fields, and how the expected `ocr_options_hash` is recomputed
  outside the gateway. The D-25 section adds children at `RLIMIT_CORE` 1 and
  its residual, the pinned seccomp programs verified by digest at load, the
  attempt-uid range lock and `kill_reason`.
- `SECURITY.md` *Live proofs*: the `security-tests-m8` suite's
  `vault_kv_m8` run (2026-12-05, 90 rows), its `k01` row and `x01`'s KV
  extension; `vault_kv_m8` is no longer listed as not run live.
- `SECURITY.md` *Live proofs*: the release-candidate run on the four stacks
  (2026-12-07), and the `o01`–`o08`, `d07` and `d08` rows in the section map.
  `postgres_m8` is no longer listed as not run live.

## [0.1.0] - 2026-10-18

### Added

- Service scaffold adapted from `fa-auth-m8`'s `examples/fastapi_full`
  (`SCAFFOLD.md` maps every file): the `fastapi-m8` application factory,
  `ConsumerServiceSettings` subclass declaring every gateway key, build-once
  auth and database dependencies, the auth event-stream lifespan, the database
  health check and the optional metrics endpoint.
- Execution-route guard: every execution router is built with a mandatory
  job-context dependency that never reads the `Authorization` header and,
  until the verifier lands, refuses every request with `401 context_invalid`.
- Run-modes: web and scheduler start scripts that wait for the database and
  exit unless `alembic_version_ai` equals the packaged head, and the
  `ai-migrate` one-shot as the only command that runs Alembic.
- Two-stage `Dockerfile` on the fleet's pinned `python:3.14-slim` digest with
  the Debian patch layer, a hash-locked install, pip/setuptools/wheel removed
  and a non-root `appuser`.
- `ruff` `TID251` bans: `auth_sdk_m8` in service code, and the credential
  version model outside `ai_gateway/credentials/`.
- CI (lint, type check, bandit, pip-audit, Trivy, tests on Python 3.12–3.14
  at 100% branch coverage, tests against the shipped lock, hadolint, image
  scan, gitleaks) and the release-only Docker publish workflow.
- Repository baseline: `.codacy.yml`, `.dockerignore`, `.gitleaks.toml`,
  `.markdownlint.yaml`, `.github/dependabot.yml`, `.github/FUNDING.yml`,
  `SECURITY.md`.
