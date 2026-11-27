# Step 10 (optional): Automatic accounts

With automatic accounts, nobody creates or deletes UniFi admins by hand. Group membership in your identity provider is the only list to maintain.

- First sign-in: when a group member without a UniFi account comes through `/sso/`, phantasma creates a local admin for them, generates a 256-bit random password, stores it, and signs them in.
- Leaving: every `RECONCILE_INTERVAL`, phantasma asks the configured directory for each mapped group's active members, then deactivates and deletes every managed UniFi account whose person is no longer in it, along with the stored password. The gateway already blocks them on their next request, so this is cleanup.
- Naming: managed accounts are `<PROVISION_PREFIX><email local part>-<16 hex characters from a hash of the email>`, for example `sso-alice-3f2a9c41d07be865`, with the display name from the ID token and last name `(SSO)`. Accounts created by earlier versions carry 6 hex characters and keep that name. Only accounts with the prefix are ever removed, so the owner, the provisioner, break-glass and hand-made admins are never touched.
- Binding: at its first sign-in an account is tied to that person's OIDC subject (`sub`), stored under the username in a binding store kept apart from the passwords. From then on only that subject can use the account, even if someone else's token carries the same email. This covers hand-made accounts too while `PROVISION=true`. The binding is removed with the account.
- Safety: if a group lookup fails, a mapped group does not exist, or every mapped group comes back empty, nothing is removed and the error is logged. One empty group among several is taken at its word, so its members' accounts are removed. A run removes at most `RECONCILE_MAX_REMOVALS` accounts, 100 by default.
- Repair: if a managed account exists but its stored password is missing, phantasma sets a new password through UniFi's API at the next sign-in of the bound person. If the binding is missing too, nothing shows whose account it is, so the sign-in is refused until an administrator steps in. See [Losing the password store](#losing-the-password-store).

UniFi's permissions shape this. Only the owner can create Super Admins. A Super Admin can create admins with a custom role. API keys cannot create admins at all. So phantasma logs in as a dedicated Super Admin, and the accounts it creates get a custom role.

1. Create the role for staff. In Admins & Users, open Roles and create `Network Admin` (or a name of your choice) with the permissions staff need, for example full Network application rights and nothing else. Set `PROVISION_ROLE` to that name.

2. From the owner account, create the provisioning account: a local Super Admin named `provisioner` (no `sso-` prefix) with a generated password. Nobody signs in with it. Treat it like break-glass.

3. Choose a writable password store. Bindings go to a second place of the same kind, so resetting the passwords does not release the accounts. Outside Kubernetes, `PASSWORD_SOURCE=files` with `PASSWORDS_DIR` and `BINDINGS_DIR` on writable volumes also works: phantasma writes each entry atomically with mode 0600, and refuses to start if either directory is not writable or both are the same.

   With `PASSWORD_SOURCE=kubernetes`, phantasma reads and writes the `phantasma-passwords` Secret through the Kubernetes API, so a new password is usable at once instead of after a volume refresh. Create the Secret with only the provisioner's password:

   ```yaml
   apiVersion: v1
   kind: Secret
   metadata: { name: phantasma-passwords, namespace: unifi }
   type: Opaque
   stringData:
     provisioner: <provisioner's generated password>
   ---
   apiVersion: v1
   kind: Secret
   metadata: { name: phantasma-bindings, namespace: unifi }
   type: Opaque
   ```

   `phantasma-bindings` starts empty and holds no secret values, only which identity owns which account. Create it once and keep it out of any sync that would overwrite it.

   Keep `phantasma-passwords` in sops like the others. Once provisioning runs, it also holds the managed accounts' passwords, so reapplying the original file from Git would delete them. Apply it once, or leave it out of automated sync after the first apply. If it is reset anyway, each person gets a new password at their next sign-in, as long as `phantasma-bindings` is intact. See [Losing the password store](#losing-the-password-store).

   With `PASSWORD_SOURCE=vault`, store the provisioner's password at `secret/phantasma/provisioner` and widen the policy so phantasma can write and delete its own entries:

   ```sh
   vault policy write phantasma - <<'POLICY'
   path "secret/data/phantasma/*"              { capabilities = ["create", "read", "update"] }
   path "secret/metadata/phantasma/*"          { capabilities = ["delete"] }
   path "secret/data/phantasma-bindings/*"     { capabilities = ["create", "read", "update"] }
   path "secret/metadata/phantasma-bindings/*" { capabilities = ["delete"] }
   POLICY
   ```

4. With `PASSWORD_SOURCE=kubernetes`, allow phantasma to read and update those two Secrets and nothing else:

   ```yaml
   apiVersion: rbac.authorization.k8s.io/v1
   kind: Role
   metadata: { name: phantasma-passwords, namespace: unifi }
   rules:
     - apiGroups: [""]
       resources: [secrets]
       resourceNames: [phantasma-passwords, phantasma-bindings]
       verbs: [get, patch]
   ---
   apiVersion: rbac.authorization.k8s.io/v1
   kind: RoleBinding
   metadata: { name: phantasma-passwords, namespace: unifi }
   roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: phantasma-passwords }
   subjects: [{ kind: ServiceAccount, name: phantasma, namespace: unifi }]
   ```

5. Choose where phantasma reads group membership for cleanup with `DIRECTORY`. Every option must report a missing group as an error, so a misspelled group stops the cleanup instead of removing people.

   | `DIRECTORY` | Settings | Access it needs |
   | --- | --- | --- |
   | `authentik` | `DIRECTORY_URL` (for example `https://auth.example.com`), `DIRECTORY_TOKEN_FILE` | An API token for a service account with a role that can view users and groups |
   | `keycloak` | `DIRECTORY_URL` (the base URL, without `/realms`), `DIRECTORY_REALM`, `DIRECTORY_CLIENT_ID`, `DIRECTORY_CLIENT_SECRET_FILE` | A confidential client with service accounts on and the `realm-management` roles `view-users` and `query-groups` |
   | `http` | `DIRECTORY_URL`, optional `DIRECTORY_TOKEN_FILE` | Your own endpoint. phantasma calls `DIRECTORY_URL?group=<name>` and expects `{"members": ["a@example.com"]}`, or 404 when the group does not exist. Use it for Entra ID, Okta or anything else, with a small service of your own |
   | `file` | `DIRECTORY_FILE` | A JSON file `{"groups": {"unifi-admins": ["a@example.com"]}}`, read at every reconcile. Keep it current with any job, for example a CronJob that exports from your provider into a ConfigMap |
   | `none` | | Nothing. Accounts are still created and kept in step at sign-in, but accounts of people who leave are never removed. The gate still blocks them |

   With `authentik`, phantasma calls `GET /api/v3/core/groups/?name=<group>` and `GET /api/v3/core/users/?is_active=true&groups_by_name=<group>` and reads only names and emails. With `keycloak`, it gets a token with the client credentials grant and reads `/admin/realms/<realm>/groups` and the group's members, skipping disabled users. Store the token or client secret in a Secret, for example `phantasma-directory` with key `token`.

6. Change the Deployment from Step 5:

   ```yaml
   spec:
     template:
       spec:
         automountServiceAccountToken: true   # needed for PASSWORD_SOURCE=kubernetes
         containers:
           - name: phantasma
             env:
               - { name: PASSWORD_SOURCE, value: kubernetes }
               - { name: PROVISION, value: "true" }
               - { name: PROVISIONER_USERNAME, value: provisioner }
               - { name: PROVISION_ROLE, value: Network Admin }
               - { name: DIRECTORY, value: authentik }
               - { name: DIRECTORY_URL, value: https://auth.example.com }
               - { name: DIRECTORY_TOKEN_FILE, value: /etc/phantasma/directory/token }
             volumeMounts:
               - { name: directory, mountPath: /etc/phantasma/directory, readOnly: true }
         volumes:
           - { name: directory, secret: { secretName: phantasma-directory, defaultMode: 0440 } }
   ```

   Remove `PASSWORDS_DIR` and the `passwords` volume. Set `automountServiceAccountToken: true` on the ServiceAccount from Step 5 as well. Keep `ACCOUNTS_FILE` only for hand-made accounts, which take precedence over automatic ones.

## Roles and UniFi groups

By default every member of `REQUIRED_GROUP` gets `PROVISION_ROLE`. To give different people different access, list the mappings in a JSON file and set `ROLE_MAP_FILE`:

```json
{
  "rules": [
    { "group": "unifi-superadmins", "role": "Super Admin" },
    { "group": "unifi-admins",      "role": "Network Admin",  "unifiGroups": ["Network Team"] },
    { "group": "unifi-viewers",     "role": "Network Viewer", "unifiGroups": ["Read Only"] }
  ]
}
```

- `group` is a group or role name as it appears in the ID token and in the directory. It must exist in the directory, or every reconcile stops with an error and changes nothing, so a typo can never look like everyone leaving.
- `role` is a UniFi role name, matched without regard to case. It must exist in UniFi.
- `fallbackRole` is only used with `SUPER_ADMIN_MODE=notify` on a Super Admin rule. See [Super Admins](#super-admins).
- `unifiGroups` is optional. These are UniFi's own user groups (Admins & Users, Groups), which UniFi uses to assign Wi-Fi, VPN and door access. Missing groups are created. A managed account is added to the groups of its rule and removed from the other groups named anywhere in the file. Groups not named in the file are never touched.
- Rules are checked from top to bottom, and the first group the person is in decides. Put the most powerful rule first.
- A person in none of the mapped groups gets no UniFi account, and an existing managed account of theirs is removed at the next reconcile.
- Role and group changes happen at the person's next sign-in and at every reconcile, so moving someone between groups in your identity provider is all it takes.

Put the file in the `phantasma-accounts` ConfigMap (or one of its own) and point `ROLE_MAP_FILE` at it. It is read once at startup, so restart phantasma after changing it.

Create the roles in UniFi before using them: Admins & Users, Roles, Create. The permission areas UniFi offers include:

| Area | Choices |
| --- | --- |
| Network | Full Management, View Only, Hotspot Operator, or admin of a single site |
| User management | Full Management (managing admins and users) |
| Location management | Full Management or View Only |
| Protect, Access, Talk and other apps | Per app, when installed |

For example, `Network Admin` with Network Full Management, and `Network Viewer` with Network View Only.

## Super Admins

Super Admin is UniFi's built-in full-access role. UniFi only lets the owner account create Super Admins, change a role to or from Super Admin, change a Super Admin's groups or password, or remove one. The provisioning account cannot, even though it is a Super Admin itself. `SUPER_ADMIN_MODE` decides what phantasma does when a change needs the owner:

| Mode | What happens | Use it when |
| --- | --- | --- |
| `owner` | phantasma signs in as the owner for those changes only, and does them itself | You want Super Admins fully automatic and accept storing the owner's password |
| `notify` | phantasma asks a person to make the change, through a webhook and the log | You want Super Admins managed by people, with phantasma telling them exactly what to do |
| `deny` | The change is refused and logged | You manage Super Admins entirely by hand. Default when `OWNER_USERNAME` is not set |

Mode `owner`:

1. Store the owner's password in the password store under the key `owner` (or set `OWNER_PASSWORD_KEY`).
2. Set `OWNER_USERNAME` to the owner's UniFi username. `SUPER_ADMIN_MODE` defaults to `owner` once it is set.

Everything that does not involve a Super Admin still runs as the provisioning account. Weigh this before turning it on. The owner can do everything in UniFi, so anyone who takes over phantasma, or a bug in it, could then control the whole console. phantasma also signs in as the owner, and UniFi locks an account after 5 wrong passwords, so a stale stored owner password would lock the owner out. Keep break-glass working independently of it.

Mode `notify`:

1. Set `SUPER_ADMIN_MODE=notify`. Do not set `OWNER_USERNAME`.
2. Give every Super Admin rule a `fallbackRole`, a custom role the provisioning account can grant:

   ```json
   { "group": "unifi-superadmins", "role": "Super Admin", "fallbackRole": "Network Admin" }
   ```

3. Optionally set `NOTIFY_WEBHOOK_URL`. Without it, requests only appear in the log as `owner action needed`.

What a person is asked to do, and what the user sees meanwhile:

| Situation | Request sent | Meanwhile |
| --- | --- | --- |
| New member of a Super Admin group | `promote`: change the account's role to Super Admin | The account is created with `fallbackRole` and the person can sign in with it |
| Super Admin moved to a lower group | `demote`: change the role to the new rule's role | They keep Super Admin until a person changes it |
| Super Admin left every mapped group | `remove`: deactivate and delete the account | The gateway already blocks them, so the account is unusable |
| Super Admin's stored password is missing | `reset_password`: delete the account so it is recreated | Sign-in is refused with a message that an administrator must act |
| Super Admin's UniFi groups differ from the map | `update_groups` | Groups stay as they are |

Each request is sent once and repeated at most once a day until it is done. A failed webhook call is retried at the next opportunity. The webhook receives JSON:

```json
{
  "text": "phantasma needs an administrator: Change the role of UniFi account sso-boss-3f2a9c41d07be865 (boss@example.com) to Super Admin.",
  "content": "same as text",
  "event": "phantasma.owner_action_needed",
  "action": "promote",
  "username": "sso-boss-3f2a9c41d07be865",
  "email": "boss@example.com",
  "role": "Super Admin"
}
```

`text` suits Slack and Mattermost incoming webhooks, `content` suits Discord, and the other fields are for scripts. No password or token is ever included.

The person making the change does it from the owner account in Admins & Users. They must keep the username, and should not change the password, because phantasma signs the person in with the password it stored.

7. Verify:

   | Test | Expected |
   | --- | --- |
   | Startup | The log shows `password source` with `provisioning=true` and no `reconcile failed` |
   | A new group member opens `/sso/` | The log shows `created UniFi account`, they land signed in, and Admins & Users lists `sso-...` with the chosen role |
   | They sign in again | No new account, same username |
   | Remove them from the group in your identity provider | Within `RECONCILE_INTERVAL` the log shows `removed UniFi account` and the account is gone |
   | Move someone to another mapped group | At their next sign-in, or within `RECONCILE_INTERVAL`, the log shows `changed UniFi role` and their UniFi groups follow |
   | Owner, provisioner and break-glass admins | Untouched |

## Losing the password store

Passwords and bindings are kept apart: `PASSWORDS_SECRET` and `BINDINGS_SECRET`, `PASSWORDS_DIR` and `BINDINGS_DIR`, or `VAULT_PATH_PREFIX` and `VAULT_BINDINGS_PREFIX`. What happens at the next sign-in depends on what was lost:

- Passwords lost, bindings kept: the bound person gets a new password and signs in. Anyone else is refused. Nothing needs doing, apart from putting back the provisioner's and the owner's passwords.
- Bindings lost, passwords kept: each account is bound again to the first identity that signs in with its email.
- Both lost: the sign-in is refused and the log says `account needs an administrator`. phantasma cannot tell the account's owner from another identity with the same email, so it does not guess.

To recover from losing both, pick one:

- Restore the binding store from a backup.
- Delete the affected `sso-` accounts in UniFi. Each person gets a new account at their next sign-in.
- Set `PROVISION_ALLOW_REBIND=true` for a short time. Each account then goes to the first identity that signs in with its email, with a new password. Use it only if no two identities in your provider can carry the same email, and remove the setting once people are back in.

Versions before the separate binding store kept bindings in the password store as `<username>.sub`. Each one is moved to the binding store the first time its account is used, so an upgrade needs no manual step.
