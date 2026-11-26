# Setup guide

phantasma works with any OpenID Connect provider that can put group or role names in the ID token, and any gateway that can check requests against a forward-auth service. The examples use authentik as the provider, Envoy Gateway as the gateway, cert-manager for certificates, and the UniFi OS Server Helm chart released as `unifi` in namespace `unifi`. Replace these names to match your environment:

| Placeholder | Meaning |
| --- | --- |
| `unifi.example.com` | Console hostname |
| `auth.example.com` | authentik hostname |
| `gateway.example.com` | DNS name for the gateway's client certificate. Used only for this purpose |
| `my-ca-issuer` | cert-manager ClusterIssuer backed by your private CA |
| `private-root-ca` | ConfigMap in `unifi` holding that CA as `ca.crt` |
| `my-gateway` | Gateway resource in `envoy-gateway-system` |

## Automatic accounts are recommended

With automatic accounts, phantasma creates each person's UniFi account on their first sign-in and removes it when they leave your identity provider's groups. Nobody creates UniFi admins, handles their passwords or has to remember to delete them. Hand-made accounts are supported, but then every person joining or leaving is a manual change in UniFi and in your secrets.

To use automatic accounts, read [Automatic accounts](automatic-accounts.md) first, then follow this guide with these changes:

- Skip Step 1. Create the staff role and the provisioning account described in Automatic accounts instead.
- In Step 4, leave out the account map, and store only the provisioning account's password.
- In Step 5, add the Deployment settings from Automatic accounts.

## Before you start

- UniFi OS Server running behind Envoy Gateway, reachable at `https://unifi.example.com`.
- Envoy Gateway 1.6 or newer with the Backend API enabled, and Gateway API with `BackendTLSPolicy`.
- An OIDC identity provider that can put group or role names in the ID token, and a forward-auth service for the gate. The examples use authentik and its Kubernetes outpost. See [Other identity providers and gateways](#other-identity-providers-and-gateways).
- cert-manager with a ClusterIssuer for your private CA.
- A way to keep secrets out of Git in plain text, such as sops.
- The image `ghcr.io/jaturu/phantasma`.

## Step 1: Create a UniFi account per person

1. Generate a password for each person and keep it only in your encrypted secrets file:

   ```sh
   openssl rand -base64 32
   ```

2. In the UniFi OS console, open Admins & Users (people icon at the bottom of the left sidebar) and choose Create New.
3. Turn on Restrict to Local Access Only. Use a username matching the person, for example `alice`, paste the generated password, and pick the role they need.

## Step 2: Configure your identity provider (authentik example)

Create two providers. The proxy provider is the gate in front of the whole console. The OAuth2 provider is what phantasma signs in with. authentik's proxy provider cannot be used for the sign-in itself, because its `X-authentik-jwt` header is HS256 and its JWKS is empty.

1. Group: create `unifi-admins` and add the people who may manage UniFi.
2. Proxy provider `unifi`:
   - Mode: Forward auth (single application).
   - External host: `https://unifi.example.com`.
   - Token validity: `hours=8`.
3. Application `UniFi`, slug `unifi`, using the `unifi` proxy provider. Add a policy binding for group `unifi-admins`.
4. OAuth2/OpenID provider `phantasma`:
   - Client type: Confidential.
   - Grant types: Authorization code. New providers start with an empty list, and authorize then fails with "The request is otherwise malformed".
   - Redirect URI: strict, `https://unifi.example.com/sso/callback`.
   - Signing key: an RSA certificate, so tokens are RS256.
   - Scopes: `openid`, `email`, `profile`. The default `profile` mapping includes `groups`.
   - Note the client ID and client secret.
5. Application `Phantasma`, slug `phantasma`, using the `phantasma` provider. Add a policy binding for group `unifi-admins`. Without it authentik issues codes to every user.
6. Outpost `unifi-proxy`, type Proxy, Kubernetes integration, containing only the `UniFi` application. authentik creates Service `ak-outpost-unifi-proxy` on port 9000 in its namespace.

The issuer for `OIDC_ISSUER` is `https://auth.example.com/application/o/phantasma/`. Confirm it with:

```sh
curl -s https://auth.example.com/application/o/phantasma/.well-known/openid-configuration | jq -r .issuer
```

### Other identity providers and gateways

Nothing in phantasma is specific to authentik. Any provider works if it offers:

- A confidential OIDC client with the authorization code flow, PKCE and an RS256 (or other asymmetric) signing key.
- A claim in the ID token listing the person's groups or roles. Set `OIDC_GROUPS_CLAIM` to its name, and add a scope to `OIDC_SCOPES` if the provider only sends it on request.
- An email claim. Set `OIDC_EMAIL_CLAIM` if it has another name. See its limits in [configuration](configuration.md).
- A way to restrict the client to the admin groups, so codes are not issued to everyone.

Provider notes (check your provider's current documentation, these change):

| Provider | Groups in the ID token | Directory for cleanup |
| --- | --- | --- |
| authentik | `groups` in the default `profile` scope | `DIRECTORY=authentik` |
| Keycloak | Add a Group Membership mapper with claim name `groups` and full group path off | `DIRECTORY=keycloak` |
| Microsoft Entra ID | Prefer app roles: they arrive in the `roles` claim, so set `OIDC_GROUPS_CLAIM=roles`. A `groups` claim usually carries object IDs, not names | `DIRECTORY=http` or `file`, fed by your own Graph API job |
| Okta | Add a groups claim to the authorization server, with a filter for the UniFi groups | `DIRECTORY=http` or `file` |
| Google Workspace | Google's ID token has no groups claim. Put a broker such as authentik or Keycloak in front | Through the broker |

The forward-auth gate in front of the console can be any service your gateway can call, such as authentik's outpost, oauth2-proxy, Authelia or Pomerium, or your gateway's own OIDC support if it can restrict access by group. With Traefik use its ForwardAuth middleware, and with ingress-nginx use `auth-url`. The requirements stay the same: check every path of the console hostname, route the service's own sign-in path to it without a check, and only pass people in the admin groups.


## Step 3: Certificates

phantasma needs a server certificate, and the gateway needs a client certificate that phantasma will accept.

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: phantasma-tls, namespace: unifi }
spec:
  secretName: phantasma-tls
  dnsNames: [phantasma.unifi.svc.cluster.local]
  usages: [server auth]
  duration: 720h
  renewBefore: 240h
  issuerRef: { kind: ClusterIssuer, name: my-ca-issuer }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: envoy-backend-client, namespace: envoy-gateway-system }
spec:
  secretName: envoy-backend-client
  dnsNames: [gateway.example.com]
  usages: [client auth]
  duration: 720h
  renewBefore: 240h
  issuerRef: { kind: ClusterIssuer, name: my-ca-issuer }
```

phantasma reloads its own certificate when the files change, so renewals need no restart.

## Step 4: Secrets and account map

Create these from your encrypted secrets, not from plain files in Git.

```yaml
apiVersion: v1
kind: ConfigMap
metadata: { name: phantasma-accounts, namespace: unifi }
data:
  accounts.json: |
    { "alice@example.com": "alice", "bob@example.com": "bob" }
---
apiVersion: v1
kind: Secret
metadata: { name: phantasma-passwords, namespace: unifi }
type: Opaque
stringData:
  alice: <alice's generated password>
  bob: <bob's generated password>
---
apiVersion: v1
kind: Secret
metadata: { name: phantasma-oidc, namespace: unifi }
type: Opaque
stringData:
  client-secret: <phantasma provider client secret>
```

Limit who can read Secrets in the `unifi` namespace, and keep Kubernetes audit logging on for them. If you use Vault instead, skip `phantasma-passwords` and follow [Step 9](#step-9-optional-passwords-from-vault).

### Password files (the default source)

With `PASSWORD_SOURCE=files`, phantasma reads `PASSWORDS_DIR/<username>` at each sign-in. The file holds only the password. A trailing newline is ignored, anything else is sent to UniFi as is. The usual way to get those files is the `phantasma-passwords` Secret above, mounted as a volume, which gives one file per key.

1. Keep the Secret in your encrypted secrets store. With sops, encrypt only the values:

   ```sh
   sops --encrypt --encrypted-regex '^(data|stringData)$' phantasma-passwords.yaml > phantasma-passwords.enc.yaml
   ```

   Commit only the encrypted file. Apply it with your usual sops workflow, for example `sops --decrypt phantasma-passwords.enc.yaml | kubectl apply -f -`.

2. Each key must be exactly the UniFi username from `accounts.json`, for example `alice`. Usernames are limited to letters, digits, `.`, `_` and `-`, so a key can never point outside `PASSWORDS_DIR`. The same limit applies to `PROVISIONER_PASSWORD_KEY` and `OWNER_PASSWORD_KEY`.

3. Mount it read-only, readable by the owner and the pod group only:

   ```yaml
   volumes:
     - name: passwords
       secret: { secretName: phantasma-passwords, defaultMode: 0440 }
   ```

   Kubernetes keeps Secret volumes in memory (tmpfs), not on the node's disk. The distroless image runs as user 65532, so set `fsGroup: 65532` in the pod `securityContext` (as in Step 5) so the files belong to its group.

How changes take effect:

- Password changes: Kubernetes refreshes mounted Secret files within about a minute, and phantasma reads the file on every sign-in. No restart is needed. Change the password in UniFi at the same time, so the two never disagree for long.
- New people: `accounts.json` is read once at startup, so restart the Deployment after editing it.
- A missing file shows in the log as `stored password unavailable` and the person gets a server error instead of a UniFi session.

## Step 5: Deploy phantasma

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: { name: phantasma, namespace: unifi }
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: phantasma, namespace: unifi }
spec:
  replicas: 1 # keep at 1: account changes are serialized inside one process
  selector: { matchLabels: { app: phantasma } }
  template:
    metadata: { labels: { app: phantasma } }
    spec:
      serviceAccountName: phantasma
      automountServiceAccountToken: false
      securityContext: { runAsNonRoot: true, fsGroup: 65532, seccompProfile: { type: RuntimeDefault } }
      containers:
        - name: phantasma
          image: ghcr.io/jaturu/phantasma:0.1.0 # a released version, never a moving tag
          env:
            - { name: EXTERNAL_URL, value: https://unifi.example.com }
            - { name: UNIFI_URL, value: https://unifi-unifi-os-server-webui.unifi.svc.cluster.local }
            - { name: UNIFI_CERT_SHA256, value: "<fingerprint, see below>" }
            - { name: UNIFI_HOST, value: unifi.example.com }
            - { name: OIDC_ISSUER, value: https://auth.example.com/application/o/phantasma/ }
            - { name: OIDC_CLIENT_ID, value: <phantasma provider client ID> }
            - { name: OIDC_CLIENT_SECRET_FILE, value: /etc/phantasma/oidc/client-secret }
            - { name: REQUIRED_GROUP, value: unifi-admins }
            - { name: GATEWAY_CERT_NAME, value: gateway.example.com }
            - { name: ACCOUNTS_FILE, value: /etc/phantasma/accounts/accounts.json }
            - { name: PASSWORD_SOURCE, value: files }
            - { name: PASSWORDS_DIR, value: /etc/phantasma/passwords }
            - { name: ROOT_CA_FILE, value: /etc/phantasma/ca/ca.crt }
            - { name: CLIENT_CA_FILE, value: /etc/phantasma/ca/ca.crt }
            - { name: TLS_CERT_FILE, value: /etc/phantasma/tls/tls.crt }
            - { name: TLS_KEY_FILE, value: /etc/phantasma/tls/tls.key }
          ports:
            - { name: https, containerPort: 8443 }
            - { name: health, containerPort: 8081 }
          readinessProbe: { httpGet: { path: /, port: health } }
          livenessProbe: { httpGet: { path: /, port: health } }
          resources:
            requests: { cpu: 10m, memory: 16Mi }
            limits: { memory: 64Mi }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: [ALL] }
          volumeMounts:
            - { name: accounts, mountPath: /etc/phantasma/accounts, readOnly: true }
            - { name: passwords, mountPath: /etc/phantasma/passwords, readOnly: true }
            - { name: oidc, mountPath: /etc/phantasma/oidc, readOnly: true }
            - { name: ca, mountPath: /etc/phantasma/ca, readOnly: true }
            - { name: tls, mountPath: /etc/phantasma/tls, readOnly: true }
      volumes:
        - { name: accounts, configMap: { name: phantasma-accounts } }
        - { name: passwords, secret: { secretName: phantasma-passwords, defaultMode: 0440 } }
        - { name: oidc, secret: { secretName: phantasma-oidc, defaultMode: 0440 } }
        - { name: ca, configMap: { name: private-root-ca } }
        - { name: tls, secret: { secretName: phantasma-tls } }
---
apiVersion: v1
kind: Service
metadata: { name: phantasma, namespace: unifi }
spec:
  selector: { app: phantasma }
  ports: [{ name: https, port: 443, targetPort: https }]
```

`UNIFI_URL` is the chart's web UI Service. Check its name with `kubectl -n unifi get svc`. `UNIFI_CERT_SHA256` is the fingerprint of the certificate UniFi serves there, which phantasma requires before it sends any password. Read it from a pod in the cluster:

```sh
openssl s_client -connect unifi-unifi-os-server-webui.unifi.svc.cluster.local:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

Update the value when UniFi's certificate changes. The pod logs `listening` once it is up. It exits at startup with a clear message if a setting or file is missing, or if OIDC discovery fails.

## Step 6: Gateway

This step uses authentik's outpost as the forward-auth service. With another service, keep the same shape: the check on every route, the sign-in path of that service routed to it without a check, and mutual TLS to phantasma. Three routes share the console hostname. Gateway API picks the longest matching path prefix, so the new routes win over the chart's `/` route.

| Route | Path | Backend | Auth policy |
| --- | --- | --- | --- |
| Chart's route | `/` | UniFi web UI | `unifi-gate` |
| `phantasma` | `/sso/` | phantasma over mutual TLS | `phantasma-gate` |
| `unifi-outpost` | `/outpost.goauthentik.io/` | authentik outpost | none, it is the sign-in flow |

1. Allow the `unifi` namespace to reference the outpost Service:

   ```yaml
   apiVersion: gateway.networking.k8s.io/v1beta1
   kind: ReferenceGrant
   metadata: { name: allow-unifi, namespace: authentik }
   spec:
     from:
       - { group: gateway.envoyproxy.io, kind: SecurityPolicy, namespace: unifi }
       - { group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: unifi }
     to:
       - { group: "", kind: Service, name: ak-outpost-unifi-proxy }
   ```

2. Add the routes:

   ```yaml
   apiVersion: gateway.networking.k8s.io/v1
   kind: HTTPRoute
   metadata: { name: phantasma, namespace: unifi }
   spec:
     parentRefs: [{ name: my-gateway, namespace: envoy-gateway-system, sectionName: https }]
     hostnames: [unifi.example.com]
     rules:
       - matches: [{ path: { type: PathPrefix, value: /sso/ } }]
         backendRefs: [{ name: phantasma, port: 443 }]
       - matches: [{ path: { type: Exact, value: /login } }]
         filters:
           - type: RequestRedirect
             requestRedirect: { path: { type: ReplaceFullPath, replaceFullPath: /sso/ }, statusCode: 302 }
   ---
   apiVersion: gateway.networking.k8s.io/v1
   kind: HTTPRoute
   metadata: { name: unifi-outpost, namespace: unifi }
   spec:
     parentRefs: [{ name: my-gateway, namespace: envoy-gateway-system, sectionName: https }]
     hostnames: [unifi.example.com]
     rules:
       - matches: [{ path: { type: PathPrefix, value: /outpost.goauthentik.io/ } }]
         backendRefs: [{ name: ak-outpost-unifi-proxy, namespace: authentik, port: 9000 }]
   ```

3. Check every request against the forward-auth service. The same policy shape goes on the chart's route and on the `phantasma` route:

   ```yaml
   apiVersion: gateway.envoyproxy.io/v1alpha1
   kind: SecurityPolicy
   metadata: { name: unifi-gate, namespace: unifi }
   spec:
     targetRefs:
       - { group: gateway.networking.k8s.io, kind: HTTPRoute, name: unifi-unifi-os-server }
     extAuth:
       headersToExtAuth: [cookie, x-forwarded-proto]
       http:
         backendRefs: [{ name: ak-outpost-unifi-proxy, namespace: authentik, port: 9000 }]
         path: /outpost.goauthentik.io/auth/envoy
   ---
   apiVersion: gateway.envoyproxy.io/v1alpha1
   kind: SecurityPolicy
   metadata: { name: phantasma-gate, namespace: unifi }
   spec:
     targetRefs:
       - { group: gateway.networking.k8s.io, kind: HTTPRoute, name: phantasma }
     extAuth:
       headersToExtAuth: [cookie, x-forwarded-proto]
       http:
         backendRefs: [{ name: ak-outpost-unifi-proxy, namespace: authentik, port: 9000 }]
         path: /outpost.goauthentik.io/auth/envoy
   ```

   Nothing from the forward-auth service is passed to the backends. phantasma does not rely on any header.

4. Mutual TLS from the gateway to phantasma. Add the client certificate to the `EnvoyProxy` config your gateway already uses, and verify phantasma's server certificate:

   ```yaml
   apiVersion: gateway.envoyproxy.io/v1alpha1
   kind: EnvoyProxy
   spec:
     backendTLS:
       clientCertificateRef: { kind: Secret, name: envoy-backend-client, namespace: envoy-gateway-system }
   ---
   # Use the BackendTLSPolicy version your Gateway API install serves.
   apiVersion: gateway.networking.k8s.io/v1alpha3
   kind: BackendTLSPolicy
   metadata: { name: phantasma, namespace: unifi }
   spec:
     targetRefs: [{ group: "", kind: Service, name: phantasma }]
     validation:
       caCertificateRefs: [{ group: "", kind: ConfigMap, name: private-root-ca }]
       hostname: phantasma.unifi.svc.cluster.local
   ```

   Changing `EnvoyProxy` restarts the Envoy pods once, briefly affecting every app on that gateway. Envoy then presents this certificate to every TLS backend. Other backends ignore it, and only phantasma checks its name. Envoy connects to backends with TLS 1.2 at most unless configured otherwise, which phantasma accepts.

## Step 7: Close the other ways in

1. Remove 443 from the UniFi LoadBalancer so the gateway is the only network path to the UI. Keep 8080, 3478 and 10003 for devices. With the UniFi chart this needs a per-port Service type, so the web UI Service can be `ClusterIP` while device ports stay on the LoadBalancer.
2. In UniFi, turn off UI.com remote access. It reaches the console without passing the gateway.
3. Limit who can reach UniFi's web port inside the cluster. Without a rule, any pod can call UniFi's login directly, past the identity check, and lock accounts with wrong passwords. With a network plugin that enforces NetworkPolicy, admit only the gateway's pods and phantasma to the web UI port, and keep the device ports open to your devices. A policy that selects the UniFi pod blocks every port it does not list, and the port in a policy is the container port, not the Service port, so list the device ports too and check adoption and the break-glass port-forward afterwards.

## Step 8: Verify

| Test | Expected |
| --- | --- |
| A member opens `https://unifi.example.com/sso/` | Lands on the console signed in as their own UniFi account |
| A member saves a UniFi setting | Saves normally |
| The live dashboard updates | WebSocket connected through the gateway |
| A non-member opens any path | The identity provider or forward-auth service refuses access |
| Opening `/login` | Redirects to `/sso/` |
| Calling phantasma from another pod | Refused during the TLS handshake |
| `curl -k https://<LoadBalancer IP>/` | No answer on 443 |
| Devices inform and adopt | Unchanged, on 8080 |

phantasma logs one JSON line per sign-in with `signed in`, the email and the UniFi username. It never logs passwords, tokens or cookies.

## Step 9 (optional): Passwords from Vault

Leave `PASSWORD_SOURCE=files` until Vault or OpenBao is running. With `PASSWORD_SOURCE=vault`, phantasma logs in with its Kubernetes service account and reads `<VAULT_KV_MOUNT>/data/<VAULT_PATH_PREFIX>/<username>`, field `password`, once per sign-in. Nothing is written to disk, and Vault's audit log records each read. The Vault token is reused until 30 seconds before it expires, and a 403 triggers one fresh login.

1. Enable KV v2 and Kubernetes auth if they are not already on:

   ```sh
   vault secrets enable -path=secret kv-v2
   vault auth enable kubernetes
   vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
   ```

2. Store each password:

   ```sh
   vault kv put secret/phantasma/alice password="$(openssl rand -base64 32)"
   ```

   Use the same value when you create or reset that person's UniFi account.

3. Allow phantasma to read only its own entries:

   ```sh
   vault policy write phantasma - <<'POLICY'
   path "secret/data/phantasma/*" { capabilities = ["read"] }
   POLICY
   vault write auth/kubernetes/role/phantasma \
     bound_service_account_names=phantasma \
     bound_service_account_namespaces=unifi \
     audience=vault policies=phantasma ttl=15m
   ```

4. Change the Deployment from Step 5:

   ```yaml
   env:
     - { name: PASSWORD_SOURCE, value: vault }
     - { name: VAULT_ADDR, value: https://vault.vault.svc.cluster.local:8200 }
     - { name: VAULT_ROLE, value: phantasma }
   volumeMounts:
     - { name: vault-token, mountPath: /var/run/secrets/vault, readOnly: true }
   volumes:
     - name: vault-token
       projected:
         sources:
           - serviceAccountToken: { path: token, audience: vault, expirationSeconds: 600 }
   ```

   Remove `PASSWORDS_DIR`, the `passwords` volume and the `phantasma-passwords` Secret. Vault's TLS certificate must chain to `ROOT_CA_FILE`.

5. Sign in once through `/sso/` and check Vault's audit log for the read of `secret/data/phantasma/<username>`.

If Vault is sealed or unreachable, sign-in through `/sso/` fails until it is back.

To move a setup with hand-made accounts to automatic accounts, follow [Automatic accounts](automatic-accounts.md).
