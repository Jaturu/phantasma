# Development

The code is under `src/`, one package per concern:

| Package | Purpose |
| --- | --- |
| `src/cmd/phantasma` | The command: reads settings, wires the packages together, starts the listeners |
| `src/internal/config` | Reads and checks every setting from the environment |
| `src/internal/server` | The sign-in flow (`/sso/`, `/sso/callback`) and the mutual TLS listener |
| `src/internal/provision` | Creates, updates and removes managed UniFi accounts, and owner notifications |
| `src/internal/unifi` | Client for the UniFi OS login and users API |
| `src/internal/secrets` | Password stores: files, Kubernetes Secret, Vault |
| `src/internal/directory` | Group membership from authentik, Keycloak, an HTTP endpoint or a file |
| `src/internal/testutil` | Stand-ins for UniFi and Vault shared by the tests, never built into the image |

```sh
go vet ./...
go test -race ./...
docker build -t phantasma .
```

`src/internal/provision/live_test.go` runs provisioning against a real, disposable UniFi OS Server that has a `provisioner` Super Admin and `Network Admin` and `Network Viewer` roles. It creates, changes and removes test accounts and groups, so never point it at a console in use. `TestLiveSuperAdmin` also needs the owner's password and runs only when it is set:

```sh
LIVE_UNIFI_URL=https://127.0.0.1:11443 LIVE_PROVISIONER_PASSWORD=... LIVE_OWNER_PASSWORD=... go test -tags live -run TestLive ./src/internal/provision
```
