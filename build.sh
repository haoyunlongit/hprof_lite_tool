#!/bin/sh
# Builds the hprof analyser.
#
# The environment on this machine has GO111MODULE=off set globally, which makes
# the Go toolchain ignore go.mod and fail with "cannot find package". This
# script pins the settings, and keeps the build cache inside the project so it
# also works in a sandbox that cannot write to ~/Library/Caches.
set -eu

cd "$(dirname "$0")"
export GO111MODULE=on
export GOCACHE="${GOCACHE:-$(pwd)/.gocache}"
export GOTMPDIR="${GOTMPDIR:-/tmp}"

go build -o hprof ./cmd/hprof
echo "built ./hprof"
