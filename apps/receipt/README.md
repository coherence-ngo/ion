# Receipt

A recipient shares a transfer request, checks their own bank, then signs an acknowledgment in Ion. A donor can check it locally. This is an optional client application. It changes no Ion Core rules. Requirements ION-CON-001–004, 008, 011 and ION-ECON-007–008 apply. Existing Ion signatures, local key custody, and replacement by new records are locked. The transfer-request and acknowledgment formats are application-specific.

The receiver distributes the request directly over a channel the donor already trusts. Account ownership is checked in the banking app. Confirmation is the receiver's statement about a single transfer, not independent evidence from a bank. A request, URL, or provider observation cannot mark a payment received. Verify exact identity, reference, amount, currency and any predecessor against the current signed text using Ion Core reconstruction. Unsupported formats, altered or conflicting evidence must not show success. A saved proof remains checkable without the provider. An omitted later correction cannot be detected offline. Keep bank credentials, private keys and processor records off the site. A donor may identify themselves privately with a signed sender statement specific to their transfer.

The request object has exactly these fields in this canonical order: v (1), receiver (lowercase 64-hex Ion identity), name (payee name), payid (email or Australian mobile), ref (R plus 12 uppercase hex), cents (positive safe integer, AUD). Optional payout providers have no role in the record. The link uses a single fragment parameter r containing the UTF-8 JSON encoded as unpadded base64url. The signed public text is compact JSON in the exact order {"v":1,"type":"receipt.received","receiver":"…","ref":"…","cents":100,"currency":"AUD","terms":"…","previous":null}. A correction uses type receipt.corrected and previous equal to the original event ID; it attests a revised amount, so present both amounts alongside the original request. Issuing a second independent original for the same reference is ambiguous.

## Run or host Receipt

In the standalone source download, run `node serve.mjs` (Node 24+) and open the loopback address it prints. The editable sources and built Ion browser verifier are in `public/receipt/`. The `ion/` folder includes verifier sources. The [Ion source](https://git.coherence.ngo/coherence/ion) provides the full build and dependencies. For private transfers, any HTTPS static host can serve `public/`; preserve the headers in `_headers`. If you use Cloudflare, change the worker name and route to your own hostname in `wrangler.jsonc` before deployment. Private receipts require no bank connection or database. The community ask directory uses SQLite locally and Cloudflare D1 when hosted. Link fragments are processed in the browser. The site never moves funds.

In the full Ion checkout, build the SDK following the [integration guide](../../guides/build.md), then:

```sh
node apps/receipt/build.mjs
node --test apps/receipt/test/*.test.mjs
node apps/receipt/serve.mjs
```

The public [user guide](https://ion.coherence.ngo/receipt/guide.html) covers creating an identity, sharing a request, signing, checking, correcting and exporting. Open the same guide locally under `/receipt/guide.html`.

Signed acknowledgment text includes `terms` immediately before `previous`. It is the lowercase SHA-256 digest of the canonical UTF-8 request JSON. This binds the name, PayID and payment terms without placing those literal bank details in the public text. Unknown request versions reject; no legacy payment record is silently upgraded. Independent bank verification, processor confirmation and automatic payouts are outside this flow.

## Connect another app

The optional local MCP server can make a request, prepare unsigned text for review in Ion, check a receipt against its request, and inspect public Ion records. From the standalone download (or the built Receipt folder) run `npm ci --prefix mcp --ignore-scripts`. In your MCP client's local server configuration, choose command `node` with the absolute path to `mcp/server.mjs` as its sole argument. Set `RECEIPT_SITE_URL` if you host your own copy. To run the verification examples from the standalone download, use `node --test test/*.test.mjs`. A host with tool access sees the inputs you give it. The server runs on standard input/output; it has no signing key, bank credentials, or payment operation.

To reproduce the native Mac build, follow BUILD-CLIENT.md in the complete source download. The optional downloads/ directory on the public site contains the Mac client and its corresponding complete source. Self-hosts may link to those published downloads or supply their own build.

Release maintainers can build the Mac app from a clean release checkout using BUILD-CLIENT.md, run the web build, then run `node apps/receipt/package-mac.mjs` from the repository root. The packager uses the same target directory as Cargo and places the ad-hoc-signed app and corresponding Git source archive under `public/receipt/downloads/`. Publish that folder together with the rest of the site.

## Operate a community directory

Run Node 24 or newer. The local server hosts Receipt, the community catalog, and the same ask API as the hosted site. New submissions enter a private review queue. From the Receipt directory use `node network/manage.mjs pending`, then `node network/manage.mjs publish EVENT_ID` or `node network/manage.mjs hide EVENT_ID`. Review the proposed goal, contact page and author's public identity before publishing.

For your own domain, create a Cloudflare D1 database with Wrangler, put its ID in the ASKS binding, change the routes and worker name, choose your own rate-limit namespace ID, then run `wrangler d1 execute ASKS --remote --file network/schema.sql` followed by `wrangler deploy`. Keep the SUBMISSIONS rate-limit binding. Add `--remote` to the moderation commands to manage that host using your Wrangler login. Static-only hosts can still serve and verify private receipts. To advertise another service, add its slug, name and supported interface to network/catalog.json and serve its ask page at /networks/SLUG/api/asks. See [the public interface](network/README.md).

To review organiser notes, run `node network/manage.mjs pending-updates`, then `publish-update EVENT_ID` or `hide-update EVENT_ID` with the same command. Use `--remote` on a hosted directory. Apply the updated `network/schema.sql` before deploying. It adds a separate table for notes without rewriting existing requests.
