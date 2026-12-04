#!/bin/sh
# Use the signed, isolated iproute2 and its libraries; leave system ip and its loader untouched.
set -eu
unset LD_LIBRARY_PATH LD_PRELOAD
root=/tmp/foxhole-ram-stage-boot-v1/root
exec "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" "$root/usr/libexec/ip-full" "$@"
