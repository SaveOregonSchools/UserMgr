#!/bin/sh
# Run from a private, interactive root terminal on the target host.
set -eu
case "$1" in
    init|recover|promote|demote|check|invalidate-all) ;;
    *) echo "Expected init, recover, promote, demote, check or invalidate-all" >&2; exit 2 ;;
esac
exec systemd-run --quiet --collect --wait --pty \
    --property=User=usermgr --property=Group=usermgr \
    --property=EnvironmentFile=/etc/usermgr/service.env \
    --property=LoadCredential=usermgr.key:/etc/usermgr/usermgr.key \
    --property=UMask=0077 --property=LimitCORE=0 \
    --working-directory=/opt/usermgr \
    /opt/usermgr/.venv/bin/python -B -m usermgr "$@"
