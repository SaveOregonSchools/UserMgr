# UserMgr

UserMgr is a self-hosted account manager and single sign-on service for web apps on one HTTPS hostname. Everyone signs in with a passphrase. Two-step verification with an authenticator app is optional for regular users and required for UserMgr managers and anyone with an **Admin** role in any app. Managers create accounts, assign per-app roles, approve registrations, reset credentials and end sessions.

Apps can register through an HTTPS API or a manager can add them manually. A reverse proxy checks access on every protected request. Apps can distinguish people and individual logins, enforce roles and check continued access during long operations.

[Sign in](docs/screens/login.png) · [Two-step verification](docs/screens/login-code.png) · [My apps](docs/screens/home.png) · [My account](docs/screens/account.png) · [App registry](docs/screens/registry.png) · [User assignments](docs/screens/new-user.png)

Enter your username and passphrase to sign in. If two-step verification is on, you’ll then have five minutes to enter the six-digit code from your authenticator app. Otherwise, you’ll go straight to your requested app or **My apps**.

Selecting an app in **My apps** opens it in a new tab by default. To use the current tab, go to **My account**, uncheck **Open registered apps in new browser tabs** and select **Save preferences**. Your choice applies across devices.

## Try the local demo

Use Python 3.14 and a TOTP authenticator app. Run the commands for your platform from the project directory.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements-dev.txt
.\Start-Demo.cmd
```

**Linux**

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements-dev.txt
.venv/bin/python -m usermgr demo
```

1. Open [the loopback activation page](https://127.0.0.1:5191/usermgr/activate) in a private browser window. The demo generates a temporary self-signed certificate. A warning is expected only for this disposable local test. Use a trusted certificate in production.
2. Enter `demo` and the one-time code printed in your terminal. Scan the QR code in your authenticator app and choose a **test** passphrase. Use the manual key if needed.
3. Open **Documents** and **Reports**. Give a second account the **User** role in **Reports** only. Activate it with just a passphrase in a separate browser profile and verify that only **Reports** appears.
4. Stop the preview with Ctrl+C. It uses a temporary encrypted database and a fresh random key each time. Delete the demo entry from your authenticator when finished.

The demo simulates both apps inside UserMgr. The Linux end-to-end test below exercises the reverse proxy and registration client.

## Give a user access

**App registry** shows each application’s ID, path, status, assignment count and last authorization check. A check means the proxy contacted UserMgr. It does not establish that every route is protected.

1. Choose **Add an app manually** or **Invite an app**. For an invitation, the app submits its display name, ID and path with a one-use token bound to that ID and path for 15 minutes.
2. Configure [the Nginx access check](proxy/README.md). Review the registration and approve it. A newly approved app starts with no grants. Before granting access, verify that anonymous requests are blocked and the backend cannot be reached directly.
3. Open **Users → New user**, enter a username and select each app. Choose **User** or **Admin** for each selected app. App roles are independent of UserMgr administration. Even a UserMgr manager needs an explicit grant to open an app.
4. Deliver the one-time setup code privately to the verified recipient. They have 24 hours to redeem it at `/usermgr/activate` and 10 minutes after redemption to finish setup. Regular users can choose a passphrase alone or add an authenticator. Managers and app admins must add one, including after a reset.
5. Edit the user to change grants, disable access or end sessions. **Reset credentials** ends sessions, clears the passphrase and any authenticator, and issues a new setup code. Use it if setup was interrupted. Disabled accounts keep their grants. Enabling restores them, so review the selections first.

Before granting **Admin** to an existing user who signs in with a passphrase alone, ask them to turn on two-step verification in **My account**. Even a disabled app's **Admin** role requires it. Removing the last privileged role leaves verification on until the user turns it off.

**My account** lets regular users turn two-step verification on or off. Enter the current passphrase and a fresh code from the authenticator being added or removed. Changing a passphrase also requires a fresh code if verification is on. Either change signs out other devices. **Activity** records authentication events, grants, resets and registration changes.

## Register from an application

The [standalone Python client](usermgr_client.py) requires Python 3.10 or newer and has no runtime dependencies. Run `python -m pip install .` from the checkout to install just the client in an application's environment, or copy the single module. The server still uses Python 3.14. The [integration guide](docs/integration.md) walks through a [working Flask app](examples/flask_app.py) with personal preferences and an Admin-only CSV download.

Call `register_app` once from a trusted setup process. Keep the origin under operator control and supply the registration token privately. This [short example](examples/register_app.py) shows registration and request-time identity checks.

For example, invite the ID `reports` at `/reports/`. Replace the placeholder origin with your UserMgr URL and use the hidden token prompt.

```sh
python -m usermgr_client --origin https://manager.example.invalid --app-id reports --name "Reports" --path /reports/
```

Other languages can send `POST /usermgr/api/register` with `Content-Type: application/json` and `Authorization: Bearer <one-time-token>` over verified HTTPS. The exact JSON fields are `app_id`, `name` and `path`. A successful response returns HTTP 201 with those fields and `"status": "pending"`. After a lost response, check the registry before retrying. Never ship a persistent registration credential to the app.

Nginx checks each request with UserMgr. On success it replaces incoming identity headers with `X-UserMgr-Id` (a stable UUID), `X-UserMgr-App` (the registered ID), `X-UserMgr-Role` (`User` or `Admin`) and `X-UserMgr-Session` (a per-app login identifier). Accept traffic only from the proxy, verify the expected app ID and enforce record ownership and sensitive actions. Revocation takes effect on the next request or explicit [server-side recheck](docs/integration.md#check-long-running-work).

The sample configuration uses one trusted HTTPS origin. For separate HTTPS ports on the same hostname, see [port and cookie configuration](docs/operations.md#optional-separate-https-ports). This service does not implement cross-domain OpenID Connect or SAML.

## Production and recovery

- [Security and data storage](docs/security.md) covers SQLCipher, Argon2id, MFA, sessions and trust boundaries.
- [Ubuntu operations](docs/operations.md) covers setup, manager recovery, backups and restoration.
- [Nginx integration](proxy/README.md) covers proxy configuration, backend isolation and enforcement tests.

## Verification

Run from the project root using the virtual environment where you installed `requirements-dev.txt`. Each test uses synthetic data.

```sh
python -m pytest -q
```

Optional Chrome workflow on Windows with a local installation of Chrome and Playwright. Keep the demo stopped while running this test.

```powershell
.\.venv\Scripts\python.exe -m pip install playwright
$env:USERMGR_BROWSER_CHANNEL = "chrome"
.\.venv\Scripts\python.exe -m tests.browser_smoke
```

On Linux with Nginx, OpenSSL and the runtime requirements installed, run these without root.

```sh
python -m proxy.check
python -m proxy.e2e
python -m proxy.scoped
```

The first test checks the proxy configuration with stubs. The second exercises Nginx, SQLCipher, MFA, registration, app cookies and live revalidation over local HTTPS with one stateless test backend and the Flask Reports app. The third checks [launch recovery](docs/integration.md#launch-and-recovery-on-separate-ports) when a new app is added after login or a browser deletes or rejects a cookie.

## License

UserMgr and its Python client are licensed under the [GNU Affero General Public License, version 3.0 only](LICENSE) (`AGPL-3.0-only`).
