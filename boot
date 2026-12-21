#!/bin/sh
set -eu

case "$#:${1-}" in
    0:) set -- ;;
    1:front-end) set -- --service frontend ;;
    1:back-end) set -- --service backend ;;
    *) echo "Usage: boot [front-end|back-end]" >&2; exit 2 ;;
esac

if [ "$(pwd -P)" != /workspaces/Quilter ] || [ "${CODESPACE_NAME-}" != quilter-g47g5944r53vgqp ]; then
    echo "Run boot from /workspaces/Quilter in the private Quilter Codespace." >&2
    exit 1
fi

# A new checkout or commit needs an explicit review before boot can use it.
if ! commit=$(/usr/bin/git config --local --get quilter.reviewedCommit); then
    echo "No reviewed commit configured. See README.md for setup." >&2
    exit 1
fi
exec /usr/bin/python3 -I -B security/remote_dev.py start \
    --codespace quilter-g47g5944r53vgqp --commit "$commit" "$@"
