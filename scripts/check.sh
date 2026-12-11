#!/bin/sh
# check.sh is what CI runs: the case table, formatting, build, vet and tests.
set -eu
cd "$(dirname "$0")/.."

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

echo "== case table"
[ -f docs/evidence-to-verdict-cases.md ] || fail "the case table is missing"
ids=$(sed -n 's/^| \([BDPXC][0-9][0-9]\) |.*/\1/p' docs/evidence-to-verdict-cases.md)
[ "$(printf '%s\n' "$ids" | wc -l)" -eq 30 ] || fail "the case table does not have 30 cases"
for id in $ids; do
	grep -q "id: \"$id\"" internal/judge/judge_test.go || fail "case $id has no test"
done

echo "== format"
unformatted=$(gofmt -l .)
[ -z "$unformatted" ] || fail "not gofmt'd: $unformatted"

echo "== build"
go build ./...

echo "== vet"
go vet ./...

echo "== tests"
go test -count=1 ./...

echo "== conformance"
runner=${CHAINKIT_CONFORMANCE:-../chainkit/conformance/conformance.py}
[ -f "$runner" ] || fail "chainkit conformance runner not found; set CHAINKIT_CONFORMANCE"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go build -o "$tmp/assetcheck" ./cmd/assetcheck
python3 "$runner" "$tmp/assetcheck" --spec "${runner%/*}/specs/assetcheck.json" --allow-blocked

echo "== packaging"
scripts/test-packaging.sh

echo "all checks passed"
