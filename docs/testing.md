# Testing

Three layers, from fastest to most complete:

| Layer | Command | What it covers |
| --- | --- | --- |
| Unit tests | `go test -race ./...` | All code paths against stand-ins for UniFi, the identity provider, Kubernetes, Vault and webhooks |
| Live tests | `go test -tags live -run TestLive ./src/internal/provision` | Provisioning against a real, disposable UniFi OS Server |
| End-to-end | `test/e2e/run.sh` | The whole stack in Docker: UniFi OS Server, authentik, Envoy as the gateway, and phantasma built from this checkout |

## When the end-to-end suite runs

Neither workflow runs for documentation or configuration-only changes. Both use path filters: the unit tests run only when Go code, `go.mod`, `go.sum`, the Dockerfile, `scripts/` or their own workflow change, and the end-to-end suite additionally counts `test/e2e/`. Container images are built and pushed only for tags starting with `v`, or by running the CI workflow by hand.

The end-to-end suite takes about 10 minutes of runner time, so even code changes do not run it on their own. It runs only when one of these gates opens:

| Gate | How to open it |
| --- | --- |
| Manual run on any branch | Actions, End-to-end, Run workflow, choose the branch. Optionally set `unifi_image` to test another UniFi OS Server image |
| Pushes to chosen branches | Set the repository variable `E2E_BRANCHES` to a JSON list of exact branch names, for example `["main"]` or `["main", "release"]`. Unset means no branch runs it automatically |
| Release tags | Every pushed tag starting with `v` runs it, so a release is always tested |
| A pull request | Add the label `run-e2e`. It then runs on that pull request's pushes until the label is removed |
| Weekly | Set the repository variable `E2E_WEEKLY` to `true` to test the newest UniFi OS Server image every Monday |
| A new UniFi OS Server image | The UniFi OS Server check workflow looks for a new `ghcr.io/jaturu/unifi-os-server` version every day. When the newest phantasma release has not been tested against it, the suite runs, a pass opens a pull request for [UniFi OS Server compatibility](compatibility.md) and a failure opens an issue |

Repository variables are under Settings, Secrets and variables, Actions, Variables. The workflow still starts on other pushes, but its job is skipped before a runner starts, so it costs nothing. To require a person's approval before each run, add a GitHub environment with required reviewers and reference it from the job. On private repositories that needs a paid GitHub plan.

## Running it

It needs Docker with Compose, `curl`, `jq` and `openssl`, takes about 10 minutes, and generates every password, token and certificate at runtime. Nothing secret is stored in the repository, and in GitHub Actions the generated values are masked in the log. `test/e2e/run.sh --keep` leaves the stack running for debugging.

What the end-to-end suite checks:

| Area | Checks |
| --- | --- |
| UniFi setup | First-time setup works with a local owner and no UI.com account. The owner can create the provisioning Super Admin |
| UniFi login API | The `TOKEN` cookie is httpOnly, secure and SameSite=None. `rememberMe` gives about 30 days, without it about 2 hours. A settings change without the CSRF token is refused, and works with the token from any GET |
| UniFi limits | Five wrong passwords return 403 and the sixth 429. The locked account refuses even the right password. The lock is per account, not per address. Restarting UniFi's login service clears it. Repeated successful logins hit a per-minute limit that clears after a minute |
| Provisioning API (Go live tests) | Accounts are created with a UniFi group, a lost password is reset, a role moves from Network Admin to Network Viewer, a departed account is removed. With the owner credential a Super Admin is created, demoted, promoted and removed |
| Identity provider | The OIDC provider publishes an RS256 signing key |
| Gate | An anonymous request is sent to the identity provider. The UniFi API is not reachable anonymously. A person in no mapped group is refused and gets no UniFi session |
| Sign-in | A member signs in through `/sso/` and lands on the console with a UniFi session for their own managed account, with the mapped role and UniFi group. Settings can be changed through the gateway, and the WebSocket upgrades. `/login` sends people back to `/sso/`. Signing in again creates no second account. Another group maps to another role and UniFi group. A Super Admin rule works in `owner` mode. A lost password is reset and stored again |
| Mutual TLS | phantasma refuses a connection without a client certificate and one from the same CA with another name, and accepts the gateway's |
| Cleanup | After group changes in the identity provider: a person who left loses their account and stored password, a person moved to another group gets that role and UniFi group and leaves the old one, and a departed Super Admin is removed. The owner, the provisioner and hand-made admins are never touched |

When UniFi OS Server or the identity provider changes behavior, these checks are where it shows first.

Every check phantasma makes on its settings at startup has a unit test, including each rejected combination (for example `SUPER_ADMIN_MODE=notify` with `OWNER_USERNAME`, or a Super Admin rule without `fallbackRole` in notify mode). CI enforces this: `scripts/check-validation-coverage.sh` fails the build unless the setting-validation functions (`config.Load`, `loadProvision`, `loadDirectory`, `parseAccounts` and `provision.ParseRoleMap`) are fully covered. A new setting check cannot land without a test for it.
