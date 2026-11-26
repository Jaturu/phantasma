# UniFi behavior to know

This behavior was observed on UniFi OS Server 5.1.42 and may change between releases. [UniFi OS Server compatibility](compatibility.md) lists the versions each phantasma release has passed the end-to-end suite against.

- `POST /api/auth/login` locks an account after 5 wrong passwords and answers 429. The lock is per account, held in memory by UniFi's login service, and outlasted 30 minutes of retries. Restarting that service clears it.
- About 5 successful logins per account in one minute also return 429 for the rest of that minute.
- Sessions use `rememberMe`, so they last 30 days. Keep the gateway checking the provider on every request so removing someone from the group takes effect at once.
- Every UniFi restart ends all sessions. People simply open `/sso/` again.
- Admin management goes through `/proxy/users/api`: `POST /v2/user` creates, `PUT /v2/user/{id}` changes the password, `PUT /v2/user/{id}/deactivate` then `DELETE /v2/user/{id}` removes. UniFi refuses to delete an active admin.
