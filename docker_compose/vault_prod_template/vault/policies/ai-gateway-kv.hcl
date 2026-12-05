# vault/policies/ai-gateway-kv.hcl — the gateway's AppRole policy for the
# alternative backend (AI_CREDENTIAL_STORAGE_BACKEND=vault, KV v2; T24).
#
# The gateway's own prefix only: one path per credential version,
# ai-gateway/<deployment_id>/<credential_id>/v<version>, written once. "create"
# without "update" lets Vault itself refuse a rewrite of an existing path;
# "list" on the metadata covers the reconciliation of the installation's
# namespace; "delete" on the metadata is the material destruction (every
# version and the metadata). No "update" on data, no "undelete", no
# "destroy". The mount's config is read at boot and by health, which refuse
# a set delete_version_after. Nothing outside ai-gateway/ on ai-kv.
#
#   vault policy write ai-gateway vault/policies/ai-gateway-kv.hcl

path "ai-kv/data/ai-gateway/*" {
  capabilities = ["create", "read"]
}

path "ai-kv/metadata/ai-gateway/*" {
  capabilities = ["read", "list", "delete"]
}

path "ai-kv/config" {
  capabilities = ["read"]
}
