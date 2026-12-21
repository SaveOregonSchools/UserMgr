# Ubuntu installation and recovery

This example assumes Ubuntu, systemd, Python 3.14 with venv support, Nginx, a trusted TLS certificate and local storage. Use a dedicated HTTPS hostname. Replace `manager.example.invalid` with your hostname throughout.

## 1. Prepare a fresh installation

Review the [security boundaries](security.md) and [Nginx integration](../proxy/README.md) first. Verify that port 5190 is free, the clock is synchronized and the proposed directories and service account are unused. These commands are for an empty installation. Stop on errors. Never run an initialization sequence over existing data.

Copy the source tree to a staging directory on the server. Exclude virtual environments, caches, keys and databases. From that directory prepare root-owned code and a dedicated service account.

```sh
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin usermgr
sudo install -d -m 0755 /opt/usermgr
sudo install -d -m 0700 /etc/usermgr
sudo install -d -m 0700 -o usermgr -g usermgr /var/lib/usermgr
sudo cp -R usermgr /opt/usermgr/
sudo install -m 0644 requirements.txt usermgr_client.py /opt/usermgr/
sudo install -m 0755 deploy/usermgr-admin.sh /usr/local/sbin/usermgr-admin
sudo install -m 0644 deploy/usermgr.service /etc/systemd/system/usermgr.service
sudo install -m 0600 deploy/service.env.example /etc/usermgr/service.env
sudo python3.14 -m venv /opt/usermgr/.venv
sudo /opt/usermgr/.venv/bin/python -m pip install --only-binary=:all: -r /opt/usermgr/requirements.txt
sudo /opt/usermgr/.venv/bin/python -m pip check
sudoedit /etc/usermgr/service.env
```

Set `USERMGR_ORIGIN` to the exact HTTPS origin seen by the browser. Omit the path, trailing slash and default port. Include a nondefault port if applicable. Configure the same hostname in Nginx. Keep `USERMGR_DATABASE=/var/lib/usermgr/users.db`. Restrict write access to the source tree and runtime to the operator. Keep keys outside both.

### Optional separate HTTPS ports

For the [single-origin Nginx example](../proxy/README.md), leave `USERMGR_APP_PORTS` unset. For a separate HTTPS origin per app on the same hostname, configure a JSON object in `/etc/usermgr/service.env`. Example values for Documents and Reports follow.

```ini
USERMGR_ORIGIN=https://manager.example.invalid
USERMGR_APP_PORTS='{"/documents/":7001,"/reports/":7002}'
```

Each path needs a unique HTTPS port distinct from the manager's. These are browser-facing ports. Bind separate TLS listeners and forward to isolated internal backends on different sockets. If using the sample backend ports, move the backends to unused local sockets before binding these example TLS ports. The setting changes launch URLs and browser cookies. It does not create listeners or modify Nginx.

1. Restrict each app listener to its configured host, port and path. Reject other requests. Serve UserMgr only from its own origin.
2. On each app listener, send authorization subrequests to the private UserMgr endpoint for that app. Set `Host` to the manager's hostname and nondefault port if applicable. Forward the original URI, cookie and trusted HTTPS scheme. Direct anonymous browser navigations to the manager's full `/usermgr/launch/<app_id>` URL. Preserve 401 and 403 responses for API requests.
3. Filter application cookies and identity headers as in the proxy example. Review [cookie scope and trust boundaries](security.md#sessions-and-the-proxy). Separate ports isolate script origins, while cookies can reach the same path on any HTTPS port on the host.
4. Configure paths before registration. With this setting enabled, unlisted paths cannot register or launch. When adding an app to an existing port map, preserve existing entries, restart UserMgr with the updated map, register and approve the app, then grant access. **Existing users can stay signed in.** They can open the app from My apps or visit the protected URL. The manager supplies its path cookie at launch. Leave existing sessions, invitations and setup codes in place.

### Troubleshooting a new app

- Check an existing sign-in after changing the port map. A navigation with no app cookie should go to the manager launch URL, then to the configured app root. A successful proxy check for that root confirms delivery. The next launch can redirect automatically again.
- If no such check arrives, the next launch stops at a page with **Try again**. This also covers a canceled navigation or two tabs opening the same app together. Allow cookies for this site, reload that page, then select **Try again**. A missing or expired manager session requires normal sign-in.
- If the page persists, verify that the proxy preserves every manager `Set-Cookie` header, sends the original path and cookie to the internal check, and authorizes the exact app root including the trailing slash. Verify the approved app ID, current grant, registered path, listener port and trusted HTTPS host. Do not log cookie values. Keep API responses as 401 or 403.
- Switching between single-origin and separate-port modes changes the cookie name and path. Moving to a different hostname also changes delivery. Plan a fresh sign-in for those transitions. Before retiring or reusing a path, account for existing cookies on that path. Continue stripping them at every listener.

## 2. Initialize privately

Use a private interactive terminal. The [operator helper](../deploy/usermgr-admin.sh) uses [systemd-run](https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html) to run as the same account and load the same credential as the service. Avoid terminal recording and command transcripts during setup and recovery.

```sh
cd /opt/usermgr
sudo .venv/bin/python -B -m usermgr keygen /etc/usermgr/usermgr.key
sudo usermgr-admin init operator
sudo usermgr-admin check
sudo systemctl daemon-reload
sudo systemctl enable --now usermgr.service
sudo systemctl is-active usermgr.service
```

Choose your own initial manager name in place of `operator`. Secure the printed one-time setup code. No default password exists. Both key creation and database initialization refuse to overwrite existing files. Back up the key separately now.

The service binds only to `127.0.0.1:5190`. Before publishing a route, test its readiness locally. Substitute the manager's hostname and any nondefault port from the environment file.

```sh
curl --fail --silent --show-error -H 'Host: manager.example.invalid' \
     -H 'X-Forwarded-Proto: https' http://127.0.0.1:5190/usermgr/health
```

Expect a small JSON response identifying UserMgr as up. A missing or unreadable database must stop startup or return an error. A 400 usually means the host or scheme differs. Check `sudo journalctl -u usermgr.service` privately for startup errors. Never print a database key to diagnose it.

## 3. Enable the private manager first

Complete the host and cookie review in [Nginx integration](../proxy/README.md), then install the manager routes. Test HTTPS and confirm the internal check stays inaccessible. Use `/usermgr/activate` to enroll the first manager. Verify a fresh sign-in with a new authenticator code, logout, denial of an old session and enrollment of a disposable test account before assigning real access.

Add protected app locations one at a time. Use synthetic data to test accounts with different grants. Confirm that each account can reach only its assigned apps and data, including API endpoints, direct downloads and previews. Verify that a revoked grant blocks the next request and that a proxy failure denies access.

## 4. Operate and recover

UserMgr managers and anyone with an **Admin** grant must use two-step verification, even if the app is disabled. New and reset accounts enroll during setup when required. For an activated account using only a passphrase, UserMgr blocks both manager promotion and **Admin** assignment. Ask the user to enable two-step verification in **My account**, then reload the user and retry. Removing the last privileged role lets the user turn verification off.

| Command | Result |
| --- | --- |
| `sudo usermgr-admin check` | Checks SQLCipher page integrity, SQLite integrity and foreign keys. |
| `sudo usermgr-admin recover operator` | Revokes sessions, replaces both credentials and issues a new one-time setup code. Use for lost MFA or interrupted manager enrollment. |
| `sudo usermgr-admin promote name` | Grants UserMgr manager rights to an enabled user with an enrolled authenticator. Ends that user's sessions. |
| `sudo usermgr-admin demote name` | Removes manager rights and ends sessions. Preserves at least one enrolled manager. |
| `sudo usermgr-admin invalidate-all` | Cancels all sessions, unredeemed user setup codes and unused registration tokens. Enrolled users retain passwords and MFA. |

If a manager account is compromised, revoke its sessions immediately. Recover it privately or demote it from the console and disable it from another manager account. Review recent grants, users, registrations and resets. Reset affected user credentials. A suspected master-key compromise requires securing the host and replacing the exposed store and credentials. Generating a different key file alone will make the existing database unreadable.

## 5. Back up and restore

Use a planned outage for a simple consistent backup. Protect pending work and advise users first. Leave proxy enforcement in place while the service is stopped. Protected paths will be unavailable.

1. Stop `usermgr.service` and ensure no console command is writing. Run `sudo usermgr-admin check`. If it fails, preserve the entire current state for diagnosis.
2. Capture all of `/var/lib/usermgr`, including any SQLite sidecars, in a new private versioned backup. Keep the matching source release, pinned requirements, unit and non-secret configuration. Store `/etc/usermgr/usermgr.key` separately in a protected recovery location. Never include the key in the database backup. A machine image containing both requires independent encryption and strict access controls.
3. Restart the service, verify readiness, then check an allowed and a denied route. Keep the prior backup until a restore has been tested.
4. Practice recovery in isolation. Use a new private directory and a copy of the original key in a different private directory. Set `USERMGR_DATABASE` and `USERMGR_KEY_FILE` to the copied files and run `python -m usermgr check` using the same release. This CLI requires only the file paths. Use 0700 directories and 0600 files owned by the recovery account.
5. For a live restore, stop the service and preserve the current database and key as a separate rollback set. Restore the matching files with the original ownership and modes. Keep application access closed. Run `sudo usermgr-admin check` followed by `sudo usermgr-admin invalidate-all` **before** reopening sign-in. Reconcile any password, MFA, grant, disabled-account and registration changes since the snapshot. Recover affected accounts and replace outstanding setup codes. Test access before reopening protected locations.

The service has no plaintext fallback and no alternative master key. Losing every copy of the key makes the stored information unrecoverable.

## Upgrade and rollback

1. Test a fresh copy of the candidate code and dependencies separately. Verify `python -m pytest -q`, `python -m proxy.check`, `python -m proxy.e2e` and `python -m proxy.scoped` in a disposable environment. Take a [consistent backup](#5-back-up-and-restore) and record the installed code, environment, unit and active proxy files.
2. Keep authorization enabled during the planned outage. Stop the service, retain the previous release and switch to the tested code, including the new Python module and templates. Reuse the existing database, key and origin. Do not run `init` or `keygen`. Existing stateless apps require no registration or key changes.
3. Start the service. Startup creates the account policy view and any missing tables for session bindings, pending launches, authenticator setup, sign-in code checks and user preferences, along with indexes and cleanup triggers, in one transaction. Existing accounts keep their authenticators. App links open in a new tab until a user changes this in **My account**. The user table and schema version stay unchanged. Run `sudo usermgr-admin check`, the local health request and allowed and denied requests for each existing app. Confirm that existing sessions and assignments still work. Verify that `/usermgr/login/code` is reachable through the manager proxy and that an account with two-step verification cannot open any app until the code succeeds.
4. An app added to an existing port map requires no global session reset. Verify launch with an existing session and check both delivery and recovery as described above. Introduce [stateful app support](integration.md) separately, with a check key and cookie allowlist per participating app. Validate proxy edits with `nginx -t`, reload and verify an allowed download, a revoked grant and sign-out.
5. **Before rolling back to a release that requires authenticators for everyone**, have passphrase-only users enroll in **My account**. If any remain, keep access closed, stop the service and run `sudo usermgr-admin invalidate-all`. This also cancels outstanding setup codes and registration tokens. Use `sudo usermgr-admin recover name` for each affected enabled account before reopening, then deliver fresh setup codes privately. Keep disabled accounts disabled. If later reactivated, reset their credentials so they can enroll an authenticator.
6. Restore the previous code while retaining the current encrypted database, key and added objects. Leave the proxy and grants intact for a code-only rollback. If reverting past support for session headers or live checks, first block any apps requiring them. Restart, check integrity and retest the original routes before reopening. An older version without launch repair can still loop on a missing scope. Have affected users sign out at the manager and sign back in individually. Never restore an older snapshot over later account changes. Treat a failed integrity check as a separate recovery incident.
