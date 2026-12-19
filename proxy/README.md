# Protect two applications with Nginx

This example uses one dedicated HTTPS hostname for UserMgr and two trusted, stateless applications. Nginx terminates TLS and checks each protected request with UserMgr before forwarding it.

| Service | App ID | Public path | Loopback destination |
| --- | --- | --- | --- |
| UserMgr | — | `/usermgr/` | `127.0.0.1:5190` |
| Documents | `documents` | `/documents/` | `127.0.0.1:7001` |
| Reports | `reports` | `/reports/` | `127.0.0.1:7002` |

## Configure a dedicated host

1. Choose a DNS name and provision a trusted [TLS certificate and key](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_certificate). Confirm `nginx -V` lists `--with-http_ssl_module` and `--with-http_auth_request_module`.
2. Configure UserMgr with `USERMGR_ORIGIN=https://manager.example.invalid`, replacing the placeholder with your hostname. Leave `USERMGR_APP_PORTS` unset for this single-origin configuration. Keep all three backends reachable only through the trusted proxy.
3. Copy [app.conf](app.conf) to `/etc/nginx/usermgr/app.conf`. Load [site.conf](site.conf) once under the Nginx `http` context, for example through `/etc/nginx/conf.d/usermgr.conf`. In the installed copy, replace every occurrence of `manager.example.invalid` and adjust the certificate paths. Keep the private key outside the repository. Adapt the example listeners to match your private or public access requirements.
4. Run `nginx -t` and reload Nginx only after validation passes. Confirm that the manager is available over HTTPS and that `/_usermgr_check` and `/internal/check/documents` return 404 externally.
5. In **App registry**, register and approve each application with the exact ID and path from the table. Use **Users** to grant access. A route that lacks an approved registration stays closed.

The app locations use a [trailing slash on proxy_pass](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass). For example, `/documents/items` reaches Documents as `/items`. The app receives `X-Forwarded-Prefix: /documents`. Configure its public links and redirects for that path. To add another application, duplicate the two locations for one example and update its path, literal ID, prefix and backend.

## Trust and access rules

- This is a [shared browser origin](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Same-origin_policy). Use trusted applications and keep active uploads and untrusted previews on a separate origin. Cookies can reach other paths and ports on the same host. Audit every service using that hostname.
- Backend connections must be restricted to the proxy. A loopback listener prevents direct remote access but permits other local processes. On shared systems, add operating system controls or restricted Unix sockets. Close any alternate route to an application.
- Nginx replaces identity headers with `X-UserMgr-Id`, `X-UserMgr-App`, `X-UserMgr-Role` and `X-UserMgr-Session` from the authorization response. Use `trusted_session` from [the Python client](../usermgr_client.py) with the expected app ID. Stateless apps may keep using `trusted_identity` with the original three headers. Reject a missing identity. Each application still enforces its own role checks, record ownership, CSRF protections and data boundaries.
- The sample allows GET, HEAD and same-origin POST. It filters headers in both directions and excludes application cookies. Review any app-specific header, cookie and method requirements before adapting it. Keep the UserMgr session cookie out of upstream requests and logs.
- On an anonymous request, an HTML navigation redirects to sign-in and an API request receives 401. A denied grant produces 403. If UserMgr is unavailable, [Nginx authorization](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html) blocks access. Grant changes and logout take effect on the next request.

For the [stateful Flask example](../docs/integration.md#run-the-reports-example), enable the two commented cookie directives inside the Reports location in [site.conf](site.conf). Keep the cookie maps at the HTTP level. The maps rebuild exactly one signed app cookie and fix its name, path and flags. Keep the general `Set-Cookie` filter and `proxy_pass_request_headers off` in place. The upstream cannot set a manager cookie through this configuration. Only the manager gets the authorization header sent by the server-side registration or recheck client.

## Test without changing your server

Run from the project root with OpenSSL and Nginx available. The second and third checks also require the Python runtime dependencies in [requirements.txt](../requirements.txt).

```sh
python3 -m proxy.check
python3 -m proxy.e2e
python3 -m proxy.scoped
```

All three tests run as an unprivileged user. They copy the configuration into a temporary directory, allocate loopback ports and use a temporary certificate trusted only during the test. Set `USERMGR_NGINX_BIN` to select an alternate Nginx executable. No system configuration, trust store or running service is modified.

The first check uses simulated services to validate routing, denied requests, upstream failure and header filtering. The second enables the Reports cookie rules and exercises Nginx, SQLCipher, MFA, sign-in, preferences, CSRF, role changes, protected downloads, independent revocation and logout. The third uses separate HTTPS ports to test registration after sign-in, deleted and rejected cookies, recovery and revocation. Repeat access checks with your actual applications before granting users access.
