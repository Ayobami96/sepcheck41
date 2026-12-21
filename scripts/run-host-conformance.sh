#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: run-host-conformance.sh [options]

Run host conformance checks in an isolated temporary workspace.

Options:
  -h, --help  Show this help message and exit
EOF
}

if (( $# > 0)); then
  if (( $# == 1 )) && [[ "$1" == "-h" || "$1" == "--help" ]]; then
    usage
    exit 0
  fi

  for arg in "$@"; do
    printf 'Unexpected argument: %s\n' "$arg" >&2
  done
  usage >&2
  exit 2
fi

if ! command -v cargo >/dev/null 2>&1; then
  printf 'Error: cargo is required but was not found in PATH.\n' >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK=$(mktemp -d)
WORK=$(cd "$WORK" && pwd)
trap 'rm -rf -- "$WORK"' EXIT
mkdir "$WORK/tmp"
export TMPDIR="$WORK/tmp"
cp -R "$ROOT_DIR"/{rust-toolchain.toml,Cargo.toml,Cargo.lock,docs,src,tests,examples,schemas} "$WORK/"
export CARGO_TARGET_DIR="$ROOT_DIR/target/verification-host"
export CARGO_INCREMENTAL=0
cd "$WORK"
cargo test --locked
