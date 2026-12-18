#!/usr/bin/env bash
# Runs every fuzz target in the root module for a short time each. CI runs this
# on every change; pass a longer time to search harder, for example:
#
#	scripts/fuzz.sh 10m
set -euo pipefail
cd "$(dirname "$0")/.."

fuzztime=${1:-30s}
for target in $(go test -list '^Fuzz' . | grep '^Fuzz'); do
	echo "==> $target ($fuzztime)"
	go test -run '^$' -fuzz "^${target}\$" -fuzztime "$fuzztime" .
done
