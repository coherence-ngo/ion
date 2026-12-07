#!/bin/sh
# Open the queue for this copy of Receipt using the reviewer's own local identity.
set -eu
cd "$(dirname "$0")"
PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"; export PATH
export RECEIPT_REVIEWER_BIN="${RECEIPT_REVIEWER_BIN:-/Applications/Ion Community Client.app/Contents/Helpers/ion-receipt-reviewer}"
if ! test -x "$RECEIPT_REVIEWER_BIN"; then
  echo 'Install Ion for Mac 0.1.6 or later in Applications, then open this file again.'
  exit 1
fi
if ! command -v node >/dev/null; then echo 'Install Node 24 or newer from nodejs.org.'; exit 1; fi
RECEIPT_SITE_URL=$(node --input-type=module -e 'import fs from "node:fs";import {readSettings} from "./network/community-config.mjs";const s=readSettings(JSON.parse(fs.readFileSync("receipt-community.json","utf8")));if(!s.identity) throw Error("Choose your reviewer in Community setup first.");console.log(s.host ? "https://"+s.host : "http://127.0.0.1:"+(process.env.PORT||42125))')
export RECEIPT_SITE_URL
printf 'Opening the private queue for %s\n' "$RECEIPT_SITE_URL"
vault=$(osascript -e 'POSIX path of (choose file with prompt "Choose your reviewer’s encrypted Ion vault" of type {"ionvault"})')
unlock=$(osascript -e 'POSIX path of (choose file with prompt "Choose the unlock file for this vault")')
exec node network/manage.mjs review --vault "$vault" --unlock "$unlock"
