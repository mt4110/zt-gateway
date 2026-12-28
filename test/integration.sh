#!/bin/sh
set -eu

# Test-only keys, policies and packets live in a separate temporary workspace.
# Use `nix develop --command ./test/integration.sh` for pinned runtime tools.
script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
repo_root="$(CDPATH= cd -- "${script_dir}/.." && pwd)"
exec go -C "${repo_root}" run ./test/integration "$@"
