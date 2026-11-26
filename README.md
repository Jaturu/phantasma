# phantasma

An authentication bridge that gives apps without OpenID Connect support single sign-on. phantasma signs people in with your OIDC provider, then logs them in to the app through a provisioned shadow account, injecting that account's credentials on their behalf.

It works with UniFi OS Server. UniFi OS only accepts local accounts or UI.com cloud accounts. phantasma sits behind your gateway on `/sso/`, signs the person in with your OIDC provider, then logs them in to their own local UniFi account and hands the browser UniFi's session cookie. UniFi's audit log still shows each person by name.

This is password-based SSO. phantasma holds one UniFi password per person and uses it on their behalf. People never see or type those passwords. Pair it with a gateway that checks your identity provider on every request to the console, so a UniFi password on its own is useless from the network.

## Contents

- [How it works](docs/how-it-works.md)
- [Configuration reference](docs/configuration.md)
- [Setup guide](docs/setup.md)
  - [Automatic accounts (recommended)](docs/automatic-accounts.md)
- [Best practices and risks](docs/best-practices.md)
- [Adding and removing people](docs/people.md)
- [Troubleshooting](docs/troubleshooting.md)
- [UniFi behavior to know](docs/unifi-behavior.md)
- [UniFi OS Server compatibility](docs/compatibility.md)
- [Development](docs/development.md)
- [Testing](docs/testing.md)
- [Supply chain](docs/supply-chain.md)

## License

phantasma is licensed under the GNU Affero General Public License, version 3 only (`AGPL-3.0-only`). See [LICENSE](LICENSE). If you run a modified version for others to sign in through, the license requires you to offer them its source code.

## Trademarks

UniFi is a trademark of Ubiquiti Inc. This project is not affiliated with or endorsed by Ubiquiti.
