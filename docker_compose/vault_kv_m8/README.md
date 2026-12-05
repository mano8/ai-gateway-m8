# vault_kv_m8

The gateway alone in the **production posture**, with the alternative
*Hardened Vault* backend: provider secrets in Vault KV v2 under the gateway's
prefix (`AI_CREDENTIAL_STORAGE_BACKEND=vault`), with no KEK.

Each credential version is one KV path,
`ai-kv/ai-gateway/<AI_DEPLOYMENT_ID>/<credential_id>/v<version>`, written once;
`ai_db` keeps only that path and the fingerprint. The scheduler's
`credentials` job rolls back writes that never committed, reconciles the
installation's namespace and marks material that vanished from Vault as lost
(see `SECURITY.md`, *Vault KV writes and reconciliation*).

```bash
bash init.sh
docker compose up -d
```

The bundled Vault is learning-only, as in
[`vault_transit_m8`](../vault_transit_m8/). The AppRole policy grants
`create` and `read` on `ai-kv/data/ai-gateway/*` (no `update`: Vault refuses
to rewrite a path), `read`, `list` and `delete` on
`ai-kv/metadata/ai-gateway/*`, and `read` on `ai-kv/config`, which the gateway
checks at boot and in `/health` (a set `delete_version_after` is refused).
Nothing else: no soft delete, `undelete` or `destroy`.

The live check, once the stack is up:

```bash
AI_GATEWAY_LIVE_STACK_DIR=docker_compose/vault_kv_m8 \
    python -m pytest tests/live/test_vault_kv_stack.py -o addopts="" \
    --confcutdir=tests/live -m live
```
