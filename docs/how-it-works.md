# How it works

1. The gateway checks every request to the console hostname against your identity provider (forward auth). Only members of the admin group get through.
2. The browser opens `/sso/`. The gateway connects to phantasma over mutual TLS. phantasma redirects to the provider with state, nonce and PKCE.
3. On `/sso/callback` phantasma exchanges the code with the provider directly and verifies the ID token signature, issuer, audience, expiry and nonce.
4. It checks that the `groups` claim contains `REQUIRED_GROUP` and maps the `email` claim to a UniFi username. With automatic accounts on, a person without a UniFi account gets one created at this point. It then calls UniFi's `POST /api/auth/login` with that account's stored password.
5. It copies only UniFi's `TOKEN` cookie to the browser and redirects to `/`.

No request header is trusted. The listener accepts only TLS 1.2 or 1.3 connections that present a client certificate from `CLIENT_CA_FILE` carrying the DNS name `GATEWAY_CERT_NAME`, so only your gateway can reach it.
