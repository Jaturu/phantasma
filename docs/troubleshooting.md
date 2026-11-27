# Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Pod exits with `missing required settings` | A required variable is empty. The message lists which |
| Pod exits during OIDC discovery | `OIDC_ISSUER` is wrong or the provider's TLS does not chain to `ROOT_CA_FILE` |
| Browser shows "sign-in expired, start again at /sso/" | The flow cookie expired after 5 minutes or was already used. Open `/sso/` again |
| `rejected ID token` in the log | Issuer, audience or signing key mismatch. Check the provider uses an RSA signing key and `OIDC_CLIENT_ID` is right |
| `user not in required group` | The person is not in `REQUIRED_GROUP`, or the groups claim is missing from the token. Check `OIDC_GROUPS_CLAIM` and `OIDC_SCOPES` |
| `no UniFi account mapped` | Their email is not in `accounts.json`. Emails are compared in lower case |
| `stored password unavailable` | With `files`, no file named after the username in `PASSWORDS_DIR`. With `vault`, the entry or its `password` field is missing, or Vault login failed |
| `UniFi refused login` with status 403 | The stored password does not match UniFi |
| `UniFi refused login` with status 429 | The account is locked after repeated wrong passwords, or hit about 5 successful logins in one minute. See below |
| `provisioning failed` and the person sees "could not prepare a UniFi account" | Read the rest of the log line. `role ... not found` means `PROVISION_ROLE` does not exist in UniFi. `provisioner login refused` means the provisioner password in the store is wrong or the account is locked. `CODE_UNAUTHORIZED` means the provisioner is not a Super Admin, or the role is Super Admin, which only the owner can grant |
| `reconcile failed` | The directory credential cannot list users or groups, `DIRECTORY_URL` is wrong, a mapped group does not exist in the directory, or every mapped group is empty. Nothing is changed while this persists |
| `this change needs the UniFi owner account` | `SUPER_ADMIN_MODE=deny` and a change involves a Super Admin. Choose `owner` or `notify`, or make the change by hand |
| `owner action needed` | `SUPER_ADMIN_MODE=notify` is asking a person to make a change. The rest of the line says what |
| `account changes failed` | Some accounts could not be changed. The lines before it name each account and the UniFi error |
| `updating Secret ... status 403` | The Role or RoleBinding from Step 10 is missing, or the Secret name differs from `PASSWORDS_SECRET` |
| authentik says "The request is otherwise malformed" | The authentik OAuth2 provider has no grant types. Set Authorization code |
| TLS errors between gateway and phantasma | The client certificate name differs from `GATEWAY_CERT_NAME`, or `BackendTLSPolicy` points at the wrong CA or hostname |
