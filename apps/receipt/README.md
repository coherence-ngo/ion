# Receipt

A recipient shares a transfer request, checks their own bank, then signs an acknowledgment in Ion. A donor can check it locally. This is an optional client application. It changes no Ion Core rules. Requirements ION-CON-001–004, 008, 011 and ION-ECON-007–008 apply. Existing Ion signatures, local key custody, and replacement by new records are locked. The transfer-request and acknowledgment formats are application-specific.

The receiver distributes the request directly over a channel the donor already trusts. Account ownership is checked in the banking app. Confirmation is the receiver's statement about a single transfer, not independent evidence from a bank. A request, URL, or provider observation cannot mark a payment received. Verify exact identity, reference, amount, currency and any predecessor against the current signed text using Ion Core reconstruction. Unsupported formats, altered or conflicting evidence must not show success. A saved proof remains checkable without the provider. An omitted later correction cannot be detected offline. Keep bank credentials, private keys and processor records off the site. A donor may identify themselves privately with a signed sender statement specific to their transfer.

The request object has exactly these fields in this canonical order: v (1), receiver (lowercase 64-hex Ion identity), name (payee name), payid (email or Australian mobile), ref (R plus 12 uppercase hex), cents (positive safe integer, AUD). Optional payout providers have no role in the record. The link uses a single fragment parameter r containing the UTF-8 JSON encoded as unpadded base64url. The signed public text is compact JSON in the exact order {"v":1,"type":"receipt.received","receiver":"…","ref":"…","cents":100,"currency":"AUD","terms":"…","previous":null}. A correction uses type receipt.corrected and previous equal to the original event ID; it attests a revised amount, so present both amounts alongside the original request. Issuing a second independent original for the same reference is ambiguous.

## Private transfers in Ion

In Communities, open Receipt and choose Private transfers. Keep the original link; the bank details in it stay with the people you give it to. The hosted receiver page can open that transfer directly in the installed Mac app. The receiving vault reconstructs the signed receipt and any corrections for that reference. After matching the transfer at their bank, the receiver reviews and signs locally. Before sharing, the app shows the private payment details and each record needed to verify the signature, including unrelated records in the signing history. A large proof can be saved and sent with the original request. A donor can paste the signed link into the original request to check that both agree. Prior file-based flows continue to work.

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

The hosted directory accepts requests and updates into a private queue. Only the enrolled reviewer can publish them. Open the review identity in Ion, then choose **Communities → Receipt → Listing review**. Open a submission to read its details, then sign your decision. An empty queue appears after Receipt confirms it. For terminal access, run:

```sh
node network/manage.mjs review --vault "/path/to/your.ionvault" --unlock "/path/to/your.unlock"
```

Choose the request by number. Check its title, amount, contact and organiser, or the full note for an update. Type `publish` to make that one record public. Return leaves it pending. The same tool accepts `pending`, `pending-updates`, `publish EVENT_ID`, `publish-update EVENT_ID`, `hide EVENT_ID` and `hide-update EVENT_ID`. All use the same two local files and require the enrolled key. It can run from the standalone Receipt source once the signer is installed.

### Set up your own reviewer

1. Create a dedicated identity in Ion on the owner's device. Keep the vault and its unlock file separately. In a full Ion checkout, build the local signer with `cargo build --release --locked --manifest-path apps/ion-client/Cargo.toml --bin ion-receipt-reviewer`. Put the binary on your PATH or set `RECEIPT_REVIEWER_BIN` to its absolute path.
2. Run `ion-receipt-reviewer identity /path/to/your.ionvault /path/to/your.unlock`. Set the service's `RECEIPT_REVIEWER_ID` and `RECEIPT_REVIEWER_KEY` to the printed identity and public key, respectively. Only those public values belong on the host. For Cloudflare use the Worker's configuration variables. Keep your device clock current.
3. On a local installation, set both service variables, start `node serve.mjs`, and set `RECEIPT_SITE_URL=http://127.0.0.1:42125` when running the review tool. The server applies the schema. For a new hosted installation, use the community setup page described below. Set `RECEIPT_SITE_URL` to this site's HTTPS origin on the reviewer's device. By default the tool connects to ion.coherence.ngo.

See [the directory interface](network/README.md) for signed commands, replacement of a lost device and the operator's trust boundary. A static-only host can still serve and verify private receipts.


## Set up an independent Receipt directory

Open **Networks → Run a community** on a hosted copy. With a local Ion identity open on Mac, **Communities → Find communities → Set up with this identity** fills in its two public values. Save the settings and put receipt-community.json beside serve.mjs in the unzipped starter kit. On a Mac with Node 24+, double-click **Start Receipt.command**. Elsewhere use `node serve.mjs`. Open **Networks** to see the name you chose. Local copies store their listings in .receipt-directory.sqlite. Use SQLite's backup facility and separately back up the review vault and unlock material.

For your own public directory, select **Publish on my domain**. Supply a dedicated hostname and the ID of a D1 database in your Cloudflare account. From the kit run `node publish-community.mjs --prepare` to inspect the generated configuration, or `node publish-community.mjs` to apply both schemas and deploy with an authenticated Wrangler installation. Confirm the actual hostname when prompted. Your community keeps its own signed review enrollment. In Ion for Mac 0.1.6 and later, the independent-directory signer comes with the app. Use **Review listings.command** in the kit on the reviewer's Mac to inspect the configured public queue, or the local server when no public host is set.

The assisted setup is a Receipt directory tool. A full Ion storage provider has its own [operator guide](https://git.coherence.ngo/coherence/ion/src/branch/release/receipt-transfers/guides/provider.md). The per-community settings, local notebook and review interface are optional clients (ION-CON-001–004, 008–011 and ION-ECON-007–008). Signed records, network-scoped commands, private key custody, existing links and exports retain their formats. Local project notes are portable, unverified statements. Network outages and private reviewer enrollment are surfaced separately from public listing state.
