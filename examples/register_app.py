"""Example hooks for a new Python app. Put usermgr_client.py on its import path."""

from usermgr_client import register_app, trusted_identity

APP_ID = "reports"


def register_with_usermgr(origin, one_time_token):
    """Call once from a private setup command. Discard the token afterwards."""
    return register_app(origin, APP_ID, "Reports", "/reports/", one_time_token)


def current_user(request):
    """Call on each protected request. Map PermissionError to HTTP 403."""
    # Only the authorizing Nginx proxy may reach this backend. It must
    # overwrite the UserMgr headers even when a browser supplies its own.
    identity = trusted_identity(request.headers, APP_ID)
    if identity is None:
        raise PermissionError("Authorization required.")
    # Use identity.user_id for ownership. The Admin role applies only to
    # this app. Retain all checks on what the user can do within the app.
    return identity
