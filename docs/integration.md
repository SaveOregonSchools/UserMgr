# Add an application to UserMgr

UserMgr handles sign-in, MFA, account recovery and per-app grants. The application enforces permissions on its own actions and records. Users can have different roles in different apps. A manager still needs a grant for each one.

For a local exercise with no permanent changes, run `python -m proxy.e2e` on Linux from the UserMgr checkout with the [test prerequisites](../proxy/README.md#test-without-changing-your-server). It starts an isolated HTTPS gateway, registers two apps through the client, signs in with MFA and tests the [Reports example](../examples/flask_app.py). It removes the temporary accounts and listeners when it exits.

## Install just the client

Use Python 3.10 or newer. In the application's virtual environment, install from a reviewed UserMgr source checkout or a wheel built from it. The only runtime module in the distribution is [usermgr_client.py](../usermgr_client.py). You can also copy that file directly into your project and record its revision.

```sh
python -m pip install /path/to/UserMgr
# Optional offline distribution
python -m pip wheel --no-deps --wheel-dir dist /path/to/UserMgr
```

The package name is `usermgr-client`. The import name is `usermgr_client`. The client needs no Flask, database driver or server key. Use the UserMgr server's separate Python 3.14 environment for server administration.

## Register once

1. Choose a permanent lowercase app ID, display name and top-level path. Configure the [trusted proxy](../proxy/README.md). With [separate HTTPS ports](operations.md#optional-separate-https-ports), configure the path and listener before sending the invitation.
2. In **App registry → Invite an app**, enter `reports` and `/reports/`. In a private terminal run the following command with the real manager HTTPS origin. Enter the one-time token at the hidden prompt within 15 minutes.

```sh
python -m usermgr_client --origin https://manager.example.invalid --app-id reports --name Reports --path /reports/
```

3. The installed `usermgr-register` command accepts the same arguments. To embed this in a setup tool, call `register_app(origin, "reports", "Reports", "/reports/", token)`. Supply the token only to the setup process. Never pass it in an argument, URL or persistent config. Use an operator-configured origin. If delivery is uncertain, check the registry before trying again.
4. Verify the pending registration, approve it and check that anonymous and unassigned users are denied. Assign test roles before enrolling users. Registration by itself does not secure any route. Never make registration or approval part of normal app startup.

## Authenticate each request

Only the authorizing proxy may connect to the backend. Use a restricted socket or operating system access controls. A loopback port alone is reachable by other local processes. Close other routes to the same backend. The proxy must discard client identity and forwarding headers and construct fresh ones using the verified result for a fixed app. Never forward the SSO cookie or Authorization header to the app.

| Trusted header | Client attribute | Use |
| --- | --- | --- |
| `X-UserMgr-Id` | `user_id` | Stable UUID for durable ownership within one UserMgr installation |
| `X-UserMgr-App` | `app_id` | Must equal the app's configured ID |
| `X-UserMgr-Role` | `role` | `User` or `Admin` for this app |
| `X-UserMgr-Session` | `session_id` | Non-secret, opaque ID specific to this app, login and current grant |

```python
from flask import abort, g, request
from usermgr_client import trusted_session


@app.before_request
def authorize():
    g.actor = trusted_session(request.headers, "reports")
    if g.actor is None:
        abort(403)
```

The parser validates fields. The restricted proxy connection establishes who supplied them. Never treat a submitted session ID as proof of sign-in. Restrict sensitive routes on the server, including exports, background operations and direct file URLs. Return 403 for insufficient roles. Preserve API errors and direct anonymous browser navigations to the manager's `/usermgr/launch/reports`. A protected app must deny access on missing configuration, missing identity or authorization failure.

### Launch and recovery on separate ports

Use the existing launch URL for browser navigation when the app has no session cookie. A valid manager session with an approved grant can open a newly configured app or replace a deleted path cookie without signing in again. UserMgr also repairs the cookie on the post-login handoff. No new client, headers, query parameters or app-side retry logic are required. Single-origin installations retain their root cookie and normal launch redirect.

Protect the app root itself. Forward the exact original URI, including the trailing slash, and the browser cookie to the internal authorization check. Its success confirms cookie delivery. If an automatic launch remains unconfirmed, UserMgr shows a manual **Try again** link on a subsequent launch for that login and app. See [troubleshooting](operations.md#troubleshooting-a-new-app).

A direct API request with no app cookie gets 401, including before the first launch after a new grant. A recognized login with insufficient permission gets 403. At sign-in unassigned paths now receive cookie deletions, so an unassigned app's API may see 401 where it previously saw 403. Keep both responses denied. Never automatically redirect API requests or retry a denied write.

### Sessions, preferences and account links

- Keep durable preferences and ownership under the verified UUID. If importing historical work, verify each link and retain unresolved records privately. Never infer ownership from just a name or a numeric ID.
- Bind temporary results, cancellation, CSRF state and workspace selection to the current user, app, login, role and selected workspace as applicable. Clear stale state and reject a stale write when the binding changes. A second browser has a different login ID. Revoking and restoring the grant or changing the role also rotates this app's ID.
- Give each app its own random signing key and cookie name. Use `Secure`, `HttpOnly`, `SameSite=Lax`, no Domain and a narrow path. Allowlist that cookie in both proxy directions. Signed Flask cookies are readable by the client. Keep private results, credentials and sensitive preferences on the server. Check a session-bound CSRF token and exact app Origin for writes. See the [cookie and proxy boundaries](security.md#sessions-and-the-proxy).
- Link **My account** to the configured manager origin plus `/usermgr/account`. Link **Sign out** to `/usermgr/signout`. UserMgr asks for confirmation, then posts its own CSRF-protected form to `/usermgr/logout`. This ends that browser login across apps. **My account** also offers sign-out everywhere. A stale app cookie may remain until the next request. Always check its binding again.

## Check long-running work

The proxy authorizes each new request. During an operation, use an independent **per-app service key** to ask whether the original authorization still holds. Only enable this for apps that need it. A check key can only verify an already known binding for its own app. It cannot authenticate a user, discover a session, register apps, alter grants or extend an idle session.

On the manager host, use the server virtual environment. Choose a new file in a private directory outside source control. This command does not require the database key.

```sh
python -m usermgr recheck-key reports /private/reports/recheck.key
```

The command creates a random file without overwriting another file. On Linux the parent must be mode 0700 and the key is created with mode 0600. On Windows use a private ACL. The command prints only a JSON mapping of the app ID to a SHA-256 digest. Merge it into `USERMGR_RECHECK_HASHES` in the manager's service environment, preserving other entries. For systemd, enclose the complete JSON object in single quotes. Restart UserMgr. With the variable unset all rechecks are denied and ordinary proxy checks still work.

Provision the file to the app backend through a protected secret store or service credential. Only that backend needs the file. Use a different key for each app. To rotate, generate a new file and replace the matching digest and service credential in a coordinated restart. Old keys stop working when the manager reloads its settings. Failed checks stop work during a mismatch.

```python
from pathlib import Path
from usermgr_client import Revalidator

checker = Revalidator(origin, "reports", Path(key_file).read_text("ascii").strip())


def send_batches(actor, batches):
    for batch in batches:
        if not checker.is_active(actor):
            return
        yield batch
```

Capture the immutable `SessionIdentity` at request start. Check before a sensitive action, before sending headers and regularly while processing or streaming. Stop on `False` and discard partial results. Use bounded batches so checks happen often enough for the operation. Mark truncated downloads incomplete where possible. A successful check describes one point in time and cannot undo completed work.

**Wire format.** Send a direct, verified HTTPS `POST /usermgr/api/revalidate` with `Authorization: Bearer <app-check-key>` and `Content-Type: application/json`. Supply exactly four string fields named `user_id`, `app_id`, `role` and `session_id`. No cookies, browser Origin or query parameters are allowed. The only success is HTTP 204 with `X-UserMgr-Result: active`. Reject everything else. The client uses a three-second socket timeout, never follows redirects and never caches successful checks. Do not log headers, keys, user IDs or request bodies. Restrict the endpoint to backend clients at the network layer where feasible.

## Run the Reports example

1. Follow the setup above for `reports` and `/reports/`. Use the [sample site](../proxy/site.conf) on an isolated test host. Enable the two commented cookie directives under `location ^~ /reports/`. Keep the other cookie filters in place. Validate with `nginx -t` before reloading.
2. Use a separate app environment with Flask, Gunicorn and the client. For a disposable test on Linux the server's pinned dependencies already include Flask and Gunicorn. Run from the checkout root. Set `USERMGR_ORIGIN` to the manager's exact HTTPS origin. Provide a separate random signing key. The example below assumes a private directory and a fresh signing key path.

```sh
export USERMGR_ORIGIN=https://manager.example.invalid
export REPORTS_RECHECK_KEY_FILE=/private/reports/recheck.key
export REPORTS_SECRET_FILE=/private/reports/signing.key
umask 077
python -c "import os, secrets; open(os.environ['REPORTS_SECRET_FILE'], 'xb').write(secrets.token_bytes(32))"
gunicorn --bind 127.0.0.1:7002 'examples.flask_app:configured_app()'
```

3. Sign in through the proxy. A User can change row spacing. An Admin can also download a CSV. Open a second browser profile and verify that its preferences are independent. Demote the Admin, try the old download URL and submit an old form. Both should be denied. Verify sign-out and authorization failure when the recheck service is unavailable.

## Upgrade existing apps

Update the manager first and retain the existing database and key. Startup adds session binding and launch tracking tables, indexes and triggers to the version 1 schema as needed. Existing users, grants and sign-ins are preserved. See [upgrade and rollback](operations.md#upgrade-and-rollback). Existing stateless apps can continue using `trusted_identity(headers, app_id)` with three headers. Stateful apps must receive the fourth header, use `trusted_session` and reject a missing session header. Only apps making live checks need a recheck key.
