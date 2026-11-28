# bitmule web: the marketing page at `/`, the app at `/app`

Zero-build pages. Open `app.html` in any modern browser
(needs to be served over HTTP for the ES-module import to work — the
`file://` scheme blocks dynamic imports); `index.html` is the marketing
page, and `bitmule-server` serves it for `/` and the app for `/app`.

## Serve locally

```
cd web
python3 -m http.server 8080
# browse to http://localhost:8080
```

Or point any static file host at this directory.

## Server address

The SPA defaults to same-origin. Override at runtime by setting
`window.BITMULE_SERVER` before `main.js` runs. Inline scripts are blocked
by the CSP that `bitmule-server` sends, so do this from a separate
same-origin script file (not inline) when serving the SPA from a
different host than `bitmule-server`.

If the SPA is opened via `file://`, it falls back to
`http://localhost:8443`.

## Building the wasm bundle

The SPA lazy-loads `./wasm/pkg/bitmule_client_wasm.js`. If that file
isn't present the UI still works; the status row just reads `wasm: not
built`.

To build it:

```
cargo install wasm-pack   # once
rustup target add wasm32-unknown-unknown

cd crates/bitmule-client-wasm
wasm-pack build --release --target web --out-dir ../../web/wasm/pkg
```

Refresh the SPA. Status row should read `wasm: v<version>`.

## How it works (v2)

The protocol runs in Rust compiled to wasm (`crates/bitmule-client-wasm`, the
same code as the CLI: postcard messages, sealed envelopes, key exchange,
fountain codes, proof of work). It runs in a dedicated web worker so the page
stays responsive; the page only does the UI and WebRTC.

- `v2-worker.js` — one job per worker (send / receive / request): the signaling
  websocket, relay upload and download, reading the file, assembling the
  received file in OPFS (a sync access handle where the worker has one, the
  async writable otherwise — a `SharedWorker` has no sync handle, and holding
  a film in the tab's heap is not an option; memory only without OPFS). The worker is a
  `SharedWorker` named after the transfer, so a reload attaches to the job that
  is still running; if the worker itself is gone, the journal it left in OPFS
  (see `opfs.js`) lets the next one carry on where it stopped.
- `opfs.js` — what outlives a page: the file being assembled, the spool of
  bytes whose length is not known yet, and one small journal per transfer
  (two alternating slots, newest wins, so a write torn by a crash costs one
  flush rather than the whole record).
- `v2.js` — starts a job, owns the `RTCPeerConnection`s, passes data channel
  messages to and from the worker.
- `netpolicy.js` — who may use mobile data for an upload: the page reads
  `navigator.connection` and the stored setting, the worker asks for the
  decision (start / ask / hold) and is the one that starts an upload.
- `main.js` — UI only.

Streaming send: `startSend({ streaming: true, ... })` sends data whose size is not known (a `ReadableStream`, or a
blob read as it goes). The data goes up first; the manifest and checksum follow, and the receiver checks it then. A
`ReadableStream` can be read once and repair passes need the data again, so pass `openStream: async (pass) => stream`
(opened anew for each pass), or just `stream` to have the worker keep a copy in OPFS. Streams go over the relay only.
The receiver needs no setup: it spools until the manifest arrives.

Limits: the transfer carries no file name (a receiver saves `bitmule-download`
or `bitmule-files.zip`); several files go as a store-mode zip; no UDP.

## Tests

```
node web/test/opfs_test.js        # no browser: OPFS store, journal, resume
node web/test/netpolicy_test.js   # no browser: the mobile-data rules
pip install selenium
cargo build --release -p bitmule -p bitmule-server
python3 web/test/browser_test.py [name-filter]
```

`web/test/opfs_test.js` runs `opfs.js` against an in-memory file system in
node: what a journal records and which of its two slots wins, what a reopened
file holds, what housekeeping keeps, and — with `web/test/resume-worker.js`
standing in for `v2-worker.js` — that a reloaded page attaches to the transfer
still running and that a worker that died is picked up from its journal.

`web/test/netpolicy_test.js` runs `netpolicy.js` in node: which links count as
metered, that a browser which will not say is treated as unmetered, the whole
decision table, and that a device set never to use mobile data stays held even
when something presses "start".

Drives Chrome (headless, a matching chrome/chromedriver pair from
selenium-manager's cache, or `BITMULE_CHROME` / `BITMULE_CHROMEDRIVER`) against
the CLI and itself through a local server. Every wait is 10 s.

## Layout

- `index.html`    — the marketing page served at `/` (its CSS in `bitmule.css`, its theme chooser in `bitmule.js`, so it runs under the CSP). Hero links: *Create a share* → `/app`, *Ask for files* → `/app#request`.
- `app.html`      — the single page behind `/app`: send-mode, receive-mode and request-mode UI. `bitmule-server` serves it for `/app`, redirects `/app.html` there, and its missing-path fallback serves it too, so `/send#<key>` (the shape of every invite link already printed) and the app's own client-side routes land here.
- `style.css`      — dark theme.
- `main.js`        — routes on `location.hash`: no hash → send mode, valid 64-hex hash → receive mode.
- `vendor/qrcode.js` — vendored QR generator (MIT, K. Arase).
- `bitmule.svg`    — logo + favicon.
- `wasm/pkg/*`     — populated by `wasm-pack build` (gitignored).
