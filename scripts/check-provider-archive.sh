#!/bin/sh
# Run from the root of a public source checkout before distributing its archive.
set -eu
umask 077
revision=$(git rev-parse HEAD)
trial=$(mktemp -d)
trap 'rm -rf "$trial"' EXIT
git -C "$trial" init --quiet --template=
git -C "$trial" -c user.name=Example -c user.email=test@example.invalid \
  -c core.hooksPath=/dev/null -c commit.gpgsign=false commit --quiet --allow-empty -m Example

git archive --format=tar --prefix=source/ --output="$trial/release.tar" "$revision"
tar -xf "$trial/release.tar" -C "$trial"
cd "$trial/source"
node deploy/community-pilot/operator.mjs init --state "$trial/provider" --tls local \
  --operator-label "Example operator" --certificate-owner-label "Example custodian" \
  --certificate-expiry-responsibility-label "Example responder"
node --input-type=module - "$trial/provider/public/provider.json" "$revision" <<'JS'
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const [path, revision] = process.argv.slice(2);
assert.equal(JSON.parse(readFileSync(path, "utf8")).source_revision, revision + "-archive");
JS
node deploy/community-pilot/operator.mjs config-check --state "$trial/provider"
