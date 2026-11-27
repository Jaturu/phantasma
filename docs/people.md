# Adding and removing people

With [automatic accounts](automatic-accounts.md), add or remove the person in the mapped groups in your identity provider and nothing else. The steps below are for hand-made accounts.

Adding someone:

1. Generate a password and create their local UniFi admin (Step 1).
2. Store the password in `phantasma-passwords` under their UniFi username, or in Vault.
3. Add `"their email": "their username"` to `accounts.json`.
4. Add them to `unifi-admins` in your identity provider.
5. Restart phantasma to load the new account map: `kubectl -n unifi rollout restart deploy/phantasma`.

Removing someone: remove them from `unifi-admins` first. The gateway blocks them on their next request even though their UniFi cookie may still be valid. Then delete their UniFi account, their password entry and their line in `accounts.json`.

Changing a password: change it in UniFi and in the Secret or Vault at the same time. If the two differ, sign-in fails and the account locks after 5 attempts.
