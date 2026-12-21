#!/bin/sh
set -eu

action=start
case "$#:${1-}" in
    0:) set -- ;;
    1:stop) action=stop; set -- ;;
    1:front-end) set -- --service frontend ;;
    1:back-end) set -- --service backend ;;
    1:review-debug) action=review-debug; set -- ;;
    1:editor) action=editor; set -- ;;
    1:adapter) action=adapter; set -- ;;
    1:debug) action=debug; set -- ;;
    3:debug) action=debug; set -- --break-at "$2" "$3" ;;
    *) echo "Usage: boot [front-end|back-end|stop|editor|debug [FILE LINE]]" >&2; exit 2 ;;
esac

if [ "$(pwd -P)" != /workspaces/Quilter ] || [ "${CODESPACE_NAME-}" != quilter-g47g5944r53vgqp ]; then
    echo "Run boot from /workspaces/Quilter in the private Quilter Codespace." >&2
    exit 1
fi

if [ "$action" = stop ]; then
    exec /usr/bin/python3 -I -B security/remote_dev.py stop --codespace "$CODESPACE_NAME"
fi

# A new checkout or commit needs an explicit review before boot can use it.
if ! commit=$(/usr/bin/git config --local --get quilter.reviewedCommit); then
    echo "No reviewed commit configured. See README.md for setup." >&2
    exit 1
fi
exec /usr/bin/python3 -I -B security/remote_dev.py "$action" \
    --codespace quilter-g47g5944r53vgqp --commit "$commit" "$@"
