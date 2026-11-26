# Best practices and risks

phantasma is password-based SSO for an app that has no SSO of its own, so its safety depends as much on how it is deployed as on its code. Each item below says what to do and what can go wrong if you choose otherwise. None of the risky options are blocked, because some setups need them, but choose them knowingly.

## Network exposure

- Do: put the identity check in front of every path on the console hostname, not only `/sso/`.
  Risk if not: UniFi's own login page and API stay open to anyone who can reach the hostname, and the UniFi passwords become the only barrier.
- Do: remove port 443 from UniFi's LoadBalancer so the gateway is the only way in.
  Risk if not: the LoadBalancer IP reaches UniFi directly and skips the identity check entirely.
- Do: turn off UI.com remote access.
  Risk if not: UI.com cloud accounts reach the console without passing your gateway, so offboarding in your identity provider does not cut them off.
- Do: keep device ports (8080, 3478, 10003) separate from the web UI. They carry no admin login.
- Do: limit who can reach UniFi's web port inside the cluster, for example with a NetworkPolicy that admits only the gateway and phantasma, and keep `UNIFI_CERT_SHA256` set instead of `UNIFI_INSECURE_SKIP_VERIFY`.
  Risk if not: any pod can call UniFi's login directly, past the identity check, and lock accounts with wrong passwords. Without the fingerprint, whoever can answer for `UNIFI_URL` receives the stored passwords.

## Trust between gateway and phantasma

- Do: give the gateway's client certificate a DNS name used for nothing else, and set it as `GATEWAY_CERT_NAME`.
  Risk if not: any other workload holding a certificate from the same CA with that name could call phantasma directly.
- Do: issue certificates from a private CA with short lifetimes and automatic renewal.
  Risk if not: a stolen long-lived client certificate keeps working until it expires.
- Avoid: trusting identity headers from the gateway instead of the OIDC code flow. phantasma deliberately takes identity only from an ID token it fetched itself.

## Identity provider

- Do: restrict both the forward-auth gate and the OIDC client to the admin groups in your identity provider.
  Risk if not: the gate lets anyone in, or the provider issues sign-in codes to every user. phantasma still checks groups, but the console page itself becomes reachable.
- Do: use an RSA signing key on the OIDC provider and keep the client secret in your encrypted secrets.
  Risk if not: without a signing key tokens are HMAC-signed and cannot be verified with public keys. A leaked client secret lets someone run the code exchange as phantasma, though they would still need a valid sign-in.
- Do: make sure people cannot change their own email address in the identity provider, and that it marks addresses as verified. phantasma picks the UniFi account from the email claim.
  Risk if not: someone who can set their email to a colleague's address signs in as that colleague. `OIDC_REQUIRE_VERIFIED_EMAIL` refuses unverified addresses, so only turn it off knowingly. With `PROVISION=true` each account is also bound to the first OIDC subject that uses it. Without it there is no writable store for that binding, so the email is the only tie.
- Do: give the directory credential (`DIRECTORY_TOKEN_FILE` or the Keycloak client) only read access to users and groups, and rotate it.
  Risk if not: a broader token exposes or changes your whole directory if phantasma is compromised.
- Do: name groups carefully and keep the role map in version control.
  Risk if not: a typo'd group name stops every reconcile (by design, so nobody is removed by mistake), and provisioning stays frozen until it is fixed.

## Roles and Super Admins

- Do: give staff the narrowest custom role that does their job, such as Network Full Management or View Only, and keep Super Admin for the few people who manage the console itself.
  Risk if not: every account that can sign in can also change console settings, manage other admins and touch every UniFi app.
- Choose `SUPER_ADMIN_MODE` deliberately:
  - `owner`: fully automatic. Risk: phantasma holds the one account that can do everything in UniFi. A compromise of phantasma, or a bug in it, could mean full control of the console, including removing your other admins. It also signs in as the owner regularly, so a stale stored owner password can lock the owner out after 5 attempts.
  - `notify`: a person makes Super Admin changes. Risk: changes wait on a human, and a demoted or departed Super Admin keeps the role until someone acts. The gateway still blocks people removed from the group.
  - `deny`: everything by hand. Risk: only that the rule does nothing, which is the point.
- Do: put the most powerful rule first in the role map. The first matching group wins.
  Risk if not: someone in both groups gets the lower role, or the higher one if the order is reversed by accident.

## Accounts phantasma uses

- Do: create a dedicated `provisioner` Super Admin that no person signs in with, and treat its password like break-glass.
  Risk if not: if it is shared with a person, their mistakes or lockouts break provisioning. If it leaks, the holder can create admins with any custom role and remove managed accounts.
- Do: leave `sso-` accounts to phantasma. Do not edit their passwords or usernames by hand, and give hand-made admins names without the prefix.
  Risk if not: a changed password locks that account after 5 sign-ins, and a hand-made account with the prefix can be deleted at the next reconcile.
- Optional: keep one emergency local admin outside phantasma, reachable only through `kubectl port-forward`, and rotate its password after each use.
  Trade-off: without it, an outage of the identity provider, the gateway or phantasma locks everyone out until it is fixed. With it, you keep a deliberate backdoor that many security policies do not allow. If you keep one, limit it to people who already hold cluster admin rights.

## Password storage

| Source | Good for | Risk |
| --- | --- | --- |
| `files` | Hand-made accounts, simplest setup | Passwords live in a Kubernetes Secret and in your encrypted Git. Anyone who can read Secrets in the namespace can read them all |
| `kubernetes` | Automatic accounts without Vault | Same as `files`, and the Secret changes at runtime, so a GitOps tool reapplying the original file would delete managed passwords |
| `vault` | Automatic accounts with an audit trail | Vault becomes part of every sign-in, so a sealed or unreachable Vault stops sign-ins |

- Do: limit who can read Secrets in the namespace, keep Kubernetes audit logging on, and make sure etcd encrypts Secrets at rest.
- Do: with `kubernetes`, grant only `get` and `patch` on that one Secret by name, as in Step 10.
  Risk if not: a broader role lets a compromised phantasma read every Secret in the namespace.
- Remember that anyone who can read the password store can usually also reach UniFi through the cluster, so these passwords are about as sensitive as cluster access itself.

## Notifications

- Do: use an HTTPS webhook and keep its URL secret.
  Risk if not: notifications contain usernames and email addresses. A leaked Slack or Discord webhook URL also lets anyone post into that channel, so a fake "please promote this account" message is possible. Always check a request against phantasma's own log before acting on it.

## Sessions

- Know that UniFi sessions from phantasma last 30 days.
  Risk: this is safe only while the gateway checks the identity provider on every request. If the gate is removed or bypassed, a departed person's UniFi cookie keeps working until it expires or UniFi restarts.

## Upgrades and operations

- Do: test each new UniFi OS Server version on a disposable instance with the live tests (see Development) before upgrading.
  Risk if not: phantasma relies on UniFi APIs that Ubiquiti does not document. A change can stop provisioning or sign-in. It shows up as errors in the log, not as a security hole, but nobody can sign in until it is fixed.
- Do: run one replica.
  Risk if not: two replicas can create the same account at once, and the one that loses removes the stored password. The next sign-in repairs it, but that sign-in fails first.
- Do: pin the phantasma image to a version or digest, not a moving tag.
  Risk if not: an unreviewed image can arrive on the next pod restart.
- Do: watch the log for `reconcile failed`, `provisioning failed` and `owner action needed`.
  Risk if not: departed people's managed accounts are not cleaned up, and Super Admin requests go unanswered.
- Remember that logs contain email addresses and UniFi usernames, which count as personal data in many places. They never contain passwords, tokens or cookies.
