# How UserMgr protects accounts

## Data at rest

The production default is `/var/lib/usermgr/users.db` on local storage. [SQLCipher](https://www.zetetic.net/sqlcipher/design/) encrypts database pages using AES-256 and authenticates them. Usernames, stable random UUIDs, passphrase hashes, authenticator seeds, setup state, app registrations, grants, session records, attempt counters and audit events are inside that database. UserMgr uses memory for SQLite temporary storage and refuses to start with an absent or unreadable store.

`keygen` writes 32 random bytes. The application supplies the [raw key](https://www.zetetic.net/sqlcipher/sqlcipher-api/) through the driver's key API. On Linux the default deployment keeps the source key at `/etc/usermgr/usermgr.key`, under a root-only directory. [systemd credentials](https://man7.org/linux/man-pages/man5/systemd.exec.5.html) deliver a protected copy to the service. Environment settings contain paths and the expected origin. They never need the key bytes. Keep a separately protected recovery copy.

Encryption protects a database copied without its key. The source key file itself contains the raw key. Anyone who can read both files or control the running service can access the data, including MFA seeds. Protect the host, swap, core dumps, administrator accounts and backups accordingly. Use disk encryption or a hardware-backed key service for whole-machine theft risk. A full machine image can contain both files. Protect it as sensitively as the live server.

## Authentication

- Usernames are lowercase. Store only the identity fields the apps need. There is no email delivery, address book, external QR generator, third-party login service or browser analytics.
- Passphrases are normalized to NFC and hashed with uniquely salted Argon2id using 64 MiB, three iterations and parallelism two. They are never displayed or reversibly stored. The algorithm and cost follow the [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Use a password manager. The local predictable-password filter is limited and does not query an external breach database.
- All accounts require a passphrase and an authenticator app. Verification accepts six-digit TOTP codes within one 30-second step of the server clock. Once a time step succeeds it cannot be reused. Keep clocks synchronized. TOTP can be phished. This release has no passkey support. See [OWASP multifactor guidance](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html).
- Enrollment and registration secrets have 256 bits of randomness. Only their SHA-256 digests persist. Redemption is transactional. The limited setup session cannot launch apps. Treat an unused setup code as a credential and verify the recipient independently before issuing a replacement.
- A 15-minute window limits outstanding failures to eight per account and flow, with 80 outstanding failures per source. If the proxy presents the same source address for every client, widespread failures can temporarily block sign-in for other people. Unknown accounts also trigger password hashing.
- Manager promotion and recovery require the server console. Web managers can reset ordinary accounts, which is a powerful privilege. Keep manager accounts to a minimum and verify the owner of an existing account before promoting it.

## Sessions and the proxy

Session identifiers are random and opaque. They rotate at enrollment, sign-in and passphrase change. Only digests are stored server-side. A session expires after 12 hours or approximately 30 minutes idle, with activity sampled once per minute. Protected forms require the exact HTTPS origin and a token bound to the browser cookie. See the [OWASP session management guidance](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

UserMgr sets host-only cookies with `Secure`, `HttpOnly` and `SameSite=Lax`. The delivery scope depends on configuration.

- **Default.** One `__Host-usermgr` cookie covers `/`. Every HTTPS path on that hostname can receive it. A script on any sibling path at the same origin can interact with UserMgr as the signed-in user. Only host mutually trusted apps on a shared origin.
- **Separate HTTPS ports.** With [`USERMGR_APP_PORTS`](operations.md#optional-separate-https-ports), UserMgr sets `__Secure-usermgr` at `/usermgr/`. After successful authentication it copies the same value only to configured paths with an active registration and grant. Other configured paths receive expiration headers to clear any older login. Logout expires all configured copies and revokes the session on the server. A path cookie alone grants no permission.

Browsers distinguish ports under the [same-origin policy](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Same-origin_policy), but [cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) can travel to matching paths on **any HTTPS port** on the hostname. A path limits ordinary delivery without isolating untrusted services. Use trusted listeners only, reject unexpected paths on each listener, and filter cookies in both directions. Keep untrusted code, uploads and active document previews isolated from the manager.

The proxy uses [Nginx authorization subrequests](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html). Each check revalidates the account, session, registered path, app state and grant. The sample proxy strips browser cookies before forwarding requests to the application backends and overwrites identity headers. Restrict each backend to its trusted proxy and keep the internal check private. An app registration token cannot open an application or access user accounts. Review [the proxy configuration](../proxy/README.md) before first sign-in.

Revocation blocks subsequent requests. Use [live revalidation](integration.md#check-long-running-work) during long operations. A cooperating app can stop at its next check. Bytes already delivered or buffered and actions already submitted cannot be recalled.

The proxy supplies a separate random identifier for each app and login. It does not accept that identifier as a browser credential. Encrypted bindings link it to a session and grant. Removing either deletes the binding. Role changes and disabling an app discard its corresponding bindings. Restoring access makes fresh ones. A separate random service key lets one app check a complete existing binding over HTTPS. UserMgr stores only its digest in operator configuration. Keep this key separate from database keys, cookie signing keys and registration tokens. The check neither issues cookies nor updates session activity.

## Repairing a missing app cookie

A manager request cannot see cookies scoped to a different app path. For each separate-port launch, UserMgr validates the active, fully authenticated manager session, enabled account, approved app, configured path and current grant. It then copies the validated cookie to that app path only. The trusted origin, configured port and registered path determine the destination. The cookie value stays in HTTP cookie headers. No session or login-specific app ID is rotated, the absolute expiry stays fixed and normal idle activity rules still apply.

One automatic launch may be outstanding per login and app. The encrypted database records the session digest and user and app IDs, so the limit works across workers and restarts even when the browser rejects cookies. A successful proxy check for the same login at the app root clears the marker. Other apps, background assets and revalidation requests cannot clear it. Without confirmation, a repeated launch rechecks authorization and offers a manual link with no automatic navigation. The marker grants no access and is removed with its session or grant, or when the app is disabled.

The audit log is local, has no automatic deletion schedule and is editable by a privileged operator. It is not a tamper-proof archive. Protect its backups and review retention and disk use.
