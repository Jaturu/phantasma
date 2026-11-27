# Configuration reference

| Variable | Purpose |
| --- | --- |
| `EXTERNAL_URL` | Public console URL, `https://` only. The redirect URI is `EXTERNAL_URL/sso/callback` |
| `UNIFI_URL` | UniFi web UI as reachable from phantasma, for example the in-cluster Service |
| `UNIFI_HOST` | Host header sent to UniFi, normally the console hostname |
| `UNIFI_CERT_SHA256` | Optional SHA-256 fingerprint of UniFi's certificate, 64 hex characters, colons allowed. When set, phantasma talks to UniFi only if it presents that certificate. Without it the certificate is not checked |
| `OIDC_ISSUER` | OIDC issuer URL, `https://` only, used for discovery. Must match the token's `iss` exactly |
| `OIDC_CLIENT_ID` | OIDC client ID |
| `OIDC_CLIENT_SECRET_FILE` | File holding the OIDC client secret |
| `OIDC_SCOPES` | Scopes to request, space separated, default `openid email profile`. Some providers need an extra scope such as `groups` |
| `OIDC_EMAIL_CLAIM` | Claim holding the email address, default `email` |
| `OIDC_REQUIRE_VERIFIED_EMAIL` | Default `true`: sign-in is refused unless the token carries `email_verified` set to true. Set `false` only if your provider does not send the claim and people cannot change their own email there |
| `OIDC_NAME_CLAIM` | Claim holding the display name, default `name` |
| `OIDC_GROUPS_CLAIM` | Claim holding group or role names, default `groups`. A list or a single string |
| `REQUIRED_GROUP` | Group that must appear in the `groups` claim. Optional when `ROLE_MAP_FILE` is set, where being in any mapped group is enough. This applies to hand-made accounts too |
| `GATEWAY_CERT_NAME` | DNS name the gateway's client certificate must carry |
| `ACCOUNTS_FILE` | JSON object mapping email to UniFi username. Optional with `PROVISION=true`, where it only lists hand-made accounts. Those may not be the provisioner or start with `PROVISION_PREFIX` |
| `PASSWORD_SOURCE` | Where UniFi passwords come from: `files` (default), `kubernetes` or `vault` |
| `PASSWORDS_DIR` | With `files`: directory with one file per UniFi username holding its password. Read-only from a Kubernetes Secret, or writable on a plain volume |
| `PASSWORDS_SECRET` | With `kubernetes`: Secret in the pod's namespace, read and written through the API, default `phantasma-passwords` |
| `VAULT_ADDR` | With `vault`: Vault or OpenBao URL, `https://` only, trusted through `ROOT_CA_FILE` |
| `VAULT_ROLE` | With `vault`: Kubernetes auth role |
| `VAULT_AUTH_MOUNT` | Kubernetes auth mount, default `kubernetes` |
| `VAULT_KV_MOUNT` | KV v2 mount, default `secret` |
| `VAULT_PATH_PREFIX` | Path under the KV mount, default `phantasma` |
| `VAULT_JWT_FILE` | Service account token used to log in to Vault, default `/var/run/secrets/vault/token` |
| `PROVISION` | `true` creates UniFi accounts on first sign-in and removes them when people leave the group. Default `false`. Needs a writable store: `kubernetes`, `vault`, or `files` on a writable volume (for example Docker Compose) |
| `PROVISIONER_USERNAME` | With `PROVISION`: local UniFi Super Admin that creates and removes accounts |
| `PROVISIONER_PASSWORD_KEY` | Key in the password store holding the provisioner's password, default the provisioner username |
| `PROVISION_ROLE` | Without `ROLE_MAP_FILE`: UniFi role for members of `REQUIRED_GROUP`, default `Network Admin`. It must already exist |
| `ROLE_MAP_FILE` | JSON file mapping identity-provider groups to UniFi roles and UniFi groups. See [Roles and UniFi groups](automatic-accounts.md#roles-and-unifi-groups) |
| `SUPER_ADMIN_MODE` | What to do with changes only the UniFi owner may make: `owner`, `notify` or `deny`. Default `owner` when `OWNER_USERNAME` is set, otherwise `deny`. See [Super Admins](automatic-accounts.md#super-admins) |
| `OWNER_USERNAME` | With `SUPER_ADMIN_MODE=owner`: the UniFi owner account |
| `OWNER_PASSWORD_KEY` | Key in the password store holding the owner's password, default the owner username |
| `NOTIFY_WEBHOOK_URL` | With `SUPER_ADMIN_MODE=notify`: optional `https://` webhook that receives each requested change. Its TLS certificate may chain to a public CA or to `ROOT_CA_FILE` |
| `PROVISION_PREFIX` | Username prefix that marks managed accounts, default `sso-`, at least 3 characters. Only these are ever removed |
| `RECONCILE_INTERVAL` | How often to remove accounts of people who left, default `5m`, minimum `1m` |
| `RECONCILE_MAX_REMOVALS` | Most accounts one reconcile run may remove, default `100`. The rest wait for the next run, and the log says `removal limit reached`. It slows a mass removal caused by a wrong directory answer, so there is time to notice |
| `DIRECTORY` | With `PROVISION`: where group membership is read for cleanup: `authentik`, `keycloak`, `http`, `file` or `none`. See [Step 10](automatic-accounts.md) |
| `DIRECTORY_URL` | With `authentik`, `keycloak` or `http`: base URL of the directory, `https://` only |
| `DIRECTORY_TOKEN_FILE` | With `authentik` (required) or `http` (optional): bearer token |
| `DIRECTORY_REALM` | With `keycloak`: realm name |
| `DIRECTORY_CLIENT_ID`, `DIRECTORY_CLIENT_SECRET_FILE` | With `keycloak`: service-account client |
| `DIRECTORY_FILE` | With `file`: JSON file of groups and member emails |
| `ROOT_CA_FILE` | CA for the provider's, the directory's and Vault's TLS, and for gateway client certificates unless `CLIENT_CA_FILE` is set |
| `CLIENT_CA_FILE` | Optional CA for gateway client certificates only, default `ROOT_CA_FILE`. Set it when `ROOT_CA_FILE` has to hold public CAs, so those cannot issue a certificate the listener accepts |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | Server certificate, reloaded when the files change |
| `ALLOW_INSECURE_HTTP` | Default `false`. `true` accepts `http://` for `OIDC_ISSUER`, `DIRECTORY_URL` and `NOTIFY_WEBHOOK_URL`. For test stacks only: over plain HTTP anyone on the network path can forge sign-ins |
| `LISTEN_ADDR` | TLS listener, default `:8443` |
| `HEALTH_ADDR` | Plain HTTP health check, default `:8081` |

Usernames in `ACCOUNTS_FILE` may only contain letters, digits, `.`, `_` and `-`, and every key must be an email address. phantasma refuses to start otherwise.
