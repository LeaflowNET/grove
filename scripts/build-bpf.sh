#!/usr/bin/env bash
# Rebuild internal/cni/policy/bpf/policy.bpf.o using a throwaway Alpine clang container.
# The generated ELF is committed so normal `go build` / CI never needs clang or docker.
set -euo pipefail

cd "$(dirname "$0")/../.."
OUT=internal/cni/policy/bpf/policy.bpf.o
TMP="${OUT}.tmp"

docker run --rm -v "$PWD:/src" -w /src alpine:3.20 sh -c '
  set -eu
  apk add --no-cache clang llvm linux-headers >/dev/null
  clang -O2 -g -Wall -Werror -target bpf -c internal/cni/policy/bpf/policy.bpf.c -o '"$TMP"'
'
mv "$TMP" "$OUT"
echo "built $OUT ($(wc -c < "$OUT") bytes)"
