#!/bin/sh
# The image's entry point. The image runs as the postgres account. Started with --user <uid> (so a
# report written into a mounted folder belongs to you), the uid may have no account in the image,
# and initdb refuses to run then: give it one with nss_wrapper, as the postgres image's own entry
# point does.
#
# The commands here (getent, id, find, mktemp) run with an empty environment apart from PATH, so a
# signing key set on the container is never inherited by them. Only node, the check itself, gets
# the environment, and it deletes the key variables before it starts any program.
set -eu
clean() { env -i PATH="$PATH" ${TMPDIR:+TMPDIR="$TMPDIR"} "$@"; }
if ! clean getent passwd "$(clean id -u)" >/dev/null 2>&1; then
  wrapper="$(clean find /usr/lib -maxdepth 2 -name libnss_wrapper.so -print -quit 2>/dev/null)"
  if [ -n "$wrapper" ]; then
    dir="$(clean mktemp -d)"
    printf 'restorecheck:x:%s:%s:restore check:%s:/bin/false\n' "$(clean id -u)" "$(clean id -g)" "$dir" >"$dir/passwd"
    printf 'restorecheck:x:%s:\n' "$(clean id -g)" >"$dir/group"
    export LD_PRELOAD="$wrapper" NSS_WRAPPER_PASSWD="$dir/passwd" NSS_WRAPPER_GROUP="$dir/group" HOME="$dir"
  fi
fi
exec /usr/local/bin/node /opt/restore-check/build/src/cli.js "$@"
