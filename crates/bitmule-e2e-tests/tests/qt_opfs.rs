//! What a receiving tab can do about disk, asked of the worker the app itself
//! uses.
//!
//! The web receiver keeps the file it assembles in OPFS when it can reach it,
//! and in one `Uint8Array` when it cannot (`web/opfs.js`, `Store.create`). A
//! tab's heap has a ceiling of a couple of GiB, so which of the two it is
//! decides whether a film can arrive at all.
//!
//! The job runs in a `SharedWorker` (`web/v2.js`, `Channel`), and the sync
//! access handle — the only way to write OPFS without awaiting — is not
//! available in every kind of worker. This asks both kinds, so the answer is
//! the one the app gets, not the one the standard promises.
//!
//!     cargo test -p bitmule-e2e-tests --test qt_opfs -- --nocapture
//!
//! Skips when no chromedriver is around.

mod common;

use std::time::Duration;

use anyhow::{Context, Result, bail};
use common::*;
use serde_json::{Value, json};
use thirtyfour::prelude::*;

/// A worker, of the kind `shared` names, that reports what its own handle has.
const PROBE: &str = r#"
const [shared] = args;
const probe = `
self.onconnect = (e) => { const port = e.ports[0]; run((m) => port.postMessage(m)); };
self.onmessage = () => { run((m) => self.postMessage(m)); };
async function run(send) {
  const out = { shared: true };
  out.hasPrototype = typeof FileSystemFileHandle !== "undefined" && typeof FileSystemFileHandle.prototype.createSyncAccessHandle;
  try {
    const root = await navigator.storage.getDirectory();
    out.hasRoot = true;
    const fh = await root.getFileHandle("opfs-probe.bin", { create: true });
    out.ownMethod = typeof fh.createSyncAccessHandle;
    if (out.ownMethod === "function") {
      const h = await fh.createSyncAccessHandle();
      h.truncate(1024);
      h.write(new Uint8Array([1,2,3]), { at: 0 });
      h.flush();
      out.wrote = h.getSize();
      h.close();
    }
    out.hasWritable = typeof fh.createWritable;
  } catch (e) { out.error = String(e && e.message || e); }
  send(out);
}
`;
const url = URL.createObjectURL(new Blob([probe], { type: "text/javascript" }));
const w = shared ? new SharedWorker(url) : new Worker(url);
return await new Promise((resolve) => {
  const got = (m) => resolve(m.data || m);
  if (shared) { w.port.onmessage = got; w.port.start(); }
  else { w.onmessage = got; w.postMessage(1); }
  setTimeout(() => resolve({ error: "no answer from the worker in 10 s" }), 10000);
});
"#;

async fn probe(shared: bool) -> Result<Value> {
    let env = Env::bring_up_server_only().await?;
    let mut caps = DesiredCapabilities::chrome();
    for arg in ["--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"] {
        caps.add_arg(arg)?;
    }
    let driver = WebDriver::new(&env.webdriver_url, caps).await.context("start chrome")?;
    driver.goto(format!("{}/test/page.html", env.server_url)).await?;
    let script = format!(
        "const done = arguments[arguments.length - 1];\
         const args = Array.from(arguments).slice(0, -1);\
         (async () => {{{PROBE}}})().then(done, (e) => done({{error: String(e && e.stack || e)}}));"
    );
    let ret = driver.execute_async(script, vec![json!(shared)]).await?;
    let out = ret.json().clone();
    let _ = driver.quit().await;
    Ok(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_receive_worker_knows_how_to_write_a_big_file_to_disk() -> Result<()> {
    if !need_browser("the_receive_worker_knows_how_to_write_a_big_file_to_disk")? {
        return Ok(());
    }
    let dedicated = probe(false).await?;
    let shared = probe(true).await?;
    eprintln!("[e2e] dedicated worker: {dedicated}");
    eprintln!("[e2e] shared worker:    {shared}");

    // The app's job runs in a shared worker, so that is the one that has to
    // have a way to write OPFS; a heap-only tab cannot hold a film.
    let is_fn = |k: &str| shared.get(k).and_then(Value::as_str) == Some("function");
    let writes = is_fn("ownMethod") || is_fn("hasWritable");
    if !writes {
        bail!(
            "the app's shared worker has no way to write the received file to disk: {shared}\n\
             (a dedicated worker has: {dedicated})"
        );
    }
    Ok(())
}
