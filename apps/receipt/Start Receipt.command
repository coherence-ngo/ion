#!/bin/sh
cd "$(dirname "$0")" || exit 1
PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"; export PATH
if ! command -v node >/dev/null || ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) < 24 ? 1 : 0)'; then
  echo 'Install Node 24 or newer from nodejs.org, then open Start Receipt again.'
  exit 1
fi
RECEIPT_OPEN_BROWSER=1 exec node serve.mjs
