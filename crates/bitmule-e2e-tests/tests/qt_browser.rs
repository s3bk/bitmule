//! The window shares, Chrome receives — the pair the owner uses by hand, and
//! the one his failures came from: a 9.5 MiB and a 33 MiB file that never
//! arrived in the tab ("the sender is not answering"), while the CLI sending
//! the same file to the same tab was fine.
//!
//! The Qt client has no automation for *receiving* a share in a browser, so the
//! two ends are wired here: the real `bitmule-qt6` binary, headless, told to
//! share a path with `BITMULE_QT_SHARE`, and the real web app driven with
//! thirtyfour against `web/test/page.html` (the same `v2.js` the pages load).
//!
//! The size is 6 MiB, or `BITMULE_E2E_BIG_MIB` — the owner's failures are with
//! files of tens and hundreds of MiB, and what breaks there does not break at 6.
//!
//!     cargo build -p bitmule-qt6 -p bitmule-server
//!     BITMULE_E2E_BIG_MIB=300 cargo test -p bitmule-e2e-tests --test qt_browser -- --nocapture
//!
//! Skips (not fails) when the window is not built or no chromedriver is around.

mod common;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use common::*;
use serde_json::{Value, json};
use thirtyfour::prelude::*;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

/// One wait for the window to reach a point (the link is made before the data
/// is read; the checksum follows the data).
const WAIT: Duration = Duration::from_secs(120);

/// JS: receive a share link; resolves {sha, size, kind, relayBytes, directBytes}
/// or {error}. `on: {progress}` keeps the last phase the page reported, so a
/// failure says what the tab was waiting for.
const RECEIVE: &str = r#"
const [server, link, digest] = args;
window.phase = "starting";
window.recvResult = null;
// Started, not awaited: a film takes minutes, and one `execute_async` that
// long is cut off by the driver. The suite polls `window.recvResult` instead.
(() => {
  v2.startReceive({ server, link, on: {
    progress: (p) => { window.phase = JSON.stringify(p); },
    done: async (d) => {
      window.phase = "done";
      // A film is more than a tab wants in one buffer; the size is the check then.
      let sha = null;
      if (digest) {
        const buf = new Uint8Array(await d.file.arrayBuffer());
        sha = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", buf))).map(b => b.toString(16).padStart(2, "0")).join("");
      }
      window.recvResult = { sha, size: d.size, kind: d.kind, relayBytes: d.relayBytes, directBytes: d.directBytes };
    },
    error: (m) => { window.phase = "error: " + m; window.recvResult = { error: String(m) }; },
  }}).catch((e) => { window.phase = "error: " + e; window.recvResult = { error: String(e) }; });
})();
return true;
"#;

fn big_file_mib() -> usize {
    match std::env::var("BITMULE_E2E_BIG_MIB").ok().and_then(|v| v.parse().ok()) {
        Some(mib) if mib >= 5 => mib,
        _ => 6,
    }
}

/// The window's binary: `BITMULE_QT`, else a cargo build in target/.
fn qt_bin() -> Option<PathBuf> {
    bin_path("bitmule-qt6", "BITMULE_QT")
}

/// The window, headless, told to share one file at startup.
struct QtShare {
    _child: GroupChild,
    lines: Arc<Mutex<Vec<String>>>,
    _home: Scratch,
}

impl QtShare {
    fn start(qt: &Path, server_url: &str, file: &Path) -> Result<QtShare> {
        let home = Scratch::new("qt-home")?;
        let runtime = home.path().join("run");
        std::fs::create_dir_all(&runtime)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700))?;
        }
        let host = server_url
            .split("://")
            .nth(1)
            .unwrap_or("")
            .split(['/', ':'])
            .next()
            .unwrap_or("");

        let mut cmd = Command::new(qt);
        cmd.env("QT_QPA_PLATFORM", "offscreen")
            .env("QT_QUICK_BACKEND", "software")
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join("config"))
            .env("XDG_CACHE_HOME", home.path().join("cache"))
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("XDG_DOWNLOAD_DIR", home.path().join("downloads"))
            .env("BITMULE_SERVER", server_url)
            .env("BITMULE_INSECURE", "1")
            .env("BITMULE_QT_HOSTS", host)
            .env("BITMULE_QT_SHARE", file)
            // A video is asked about before it shares; a headless run answers
            // from `BITMULE_E2E_QT_CONVERT` (`as-is`, `fast`, `balanced`, `quality`).
            .envs(std::env::var("BITMULE_E2E_QT_CONVERT").map(|m| ("BITMULE_QT_CONVERT", m)))
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0);

        let mut child = cmd.spawn().with_context(|| format!("spawn {}", qt.display()))?;
        let lines = Arc::new(Mutex::new(Vec::new()));
        let stderr = child.stderr.take().context("piped stderr")?;
        {
            let lines = lines.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    eprintln!("[qt] {line}");
                    if let Ok(mut g) = lines.lock() {
                        g.push(line);
                    }
                }
            });
        }
        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while matches!(reader.next_line().await, Ok(Some(_))) {}
            });
        }
        Ok(QtShare { _child: GroupChild::new(child), lines, _home: home })
    }

    async fn wait_for(&self, needle: &str, timeout: Duration) -> Result<String> {
        let deadline = Instant::now() + timeout;
        let mut seen = 0usize;
        loop {
            {
                let g = self.lines.lock().unwrap();
                let rest = g.get(seen..).unwrap_or(&[]);
                if let Some(line) = rest.iter().find(|l| l.contains(needle)) {
                    return Ok(line.clone());
                }
                seen = g.len();
            }
            if Instant::now() >= deadline {
                bail!(
                    "the window never said {needle:?} (waited {timeout:?})\n--- what it said ---\n{}",
                    self.transcript()
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn wait_for_link(&self) -> Result<String> {
        let line = self.wait_for("share: link ", WAIT).await?;
        let url = line
            .split_once("share: link ")
            .map(|(_, u)| u.trim().to_string())
            .unwrap_or_default();
        if !url.contains('#') {
            bail!("the window printed no link: {line}");
        }
        Ok(url)
    }

    fn transcript(&self) -> String {
        self.lines.lock().map(|g| g.join("\n")).unwrap_or_default()
    }
}

/// The web app, in Chrome, as the page the other web cases use.
struct Page {
    driver: WebDriver,
    server: String,
}

impl Page {
    async fn open(env: &Env) -> Result<Page> {
        let mut caps = DesiredCapabilities::chrome();
        for arg in ["--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--disable-features=WebRtcHideLocalIpsWithMdns"] {
            caps.add_arg(arg)?;
        }
        let driver = WebDriver::new(&env.webdriver_url, caps).await.context("start chrome")?;
        driver.set_script_timeout(Duration::from_secs(3600)).await?;
        driver.goto(format!("{}/test/page.html", env.server_url)).await?;
        let page = Page { driver, server: env.server_url.clone() };
        page.wait("!!window.testReady", Duration::from_secs(60)).await.context("page never became ready")?;
        Ok(page)
    }

    async fn run(&self, body: &str, args: Vec<Value>) -> Result<Value> {
        let script = format!(
            "const done = arguments[arguments.length - 1];\
             const args = Array.from(arguments).slice(0, -1);\
             (async () => {{{body}}})().then(done, (e) => done({{error: String(e && e.stack || e)}}));"
        );
        let ret = self.driver.execute_async(script, args).await?;
        Ok(ret.json().clone())
    }

    async fn wait(&self, expr: &str, timeout: Duration) -> Result<Value> {
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            let v = self.driver.execute(format!("return {expr};"), vec![]).await?.json().clone();
            if !matches!(v, Value::Null | Value::Bool(false)) {
                return Ok(v);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        bail!("timeout waiting for `{expr}`")
    }

    /// What the tab is doing right now, for a failure message.
    async fn phase(&self) -> String {
        self.driver
            .execute("return window.phase || '';", vec![])
            .await
            .ok()
            .map(|r| r.json().to_string())
            .unwrap_or_default()
    }

    async fn close(self) {
        let _ = self.driver.quit().await;
    }
}

fn hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_window_shares_a_big_file_and_chrome_receives_it() -> Result<()> {
    let Some(qt) = qt_bin() else {
        eprintln!("[e2e] skipping: no bitmule-qt6 binary (cargo build -p bitmule-qt6)");
        return Ok(());
    };
    if !need_browser("the_window_shares_a_big_file_and_chrome_receives_it")? {
        return Ok(());
    }
    let env = Env::bring_up().await?;
    let src = Scratch::new("files")?;

    // `BITMULE_E2E_BIG_MIB` makes a random file of that size; `BITMULE_E2E_BIG_FILE`
    // shares one that is already there (the owner's film), which is the case a
    // random file cannot stand in for: it is bigger than any one buffer.
    let (file, size, want) = match std::env::var_os("BITMULE_E2E_BIG_FILE") {
        Some(p) => {
            let p = PathBuf::from(p);
            let size = std::fs::metadata(&p)
                .with_context(|| format!("stat {}", p.display()))?
                .len();
            (p, size, None)
        }
        None => {
            let (file, want) = make_random_file(src.path(), big_file_mib() << 20)?;
            let size = std::fs::metadata(&file)?.len();
            (file, size, Some(want))
        }
    };
    // A whole-file hash in the tab is worth its cost up to a point; a film is
    // not what a tab holds in one buffer, so there the size is the check.
    let digest = want.is_some();
    eprintln!(
        "[e2e] sharing {} ({:.1} MiB) from the window to chrome",
        file.display(),
        size as f64 / (1 << 20) as f64
    );

    let app = QtShare::start(&qt, &env.server_url, &file)?;
    // Over 4 MiB the window streams: the link is made before the data is read.
    let line = app.wait_for("share: ", WAIT).await.context("the window never started a share")?;
    eprintln!("[e2e] the window: {line}");
    let link = app.wait_for_link().await.context("the window made no link")?;
    eprintln!("[e2e] the window's link: {link}");
    let key = link.split('#').nth(1).context("the link has no key")?.to_string();

    let page = Page::open(&env).await?;
    let started = Instant::now();
    // A MiB a second is the floor this box has shown; the ceiling is only a guard.
    let wait = WAIT + Duration::from_secs(size >> 20);
    page.run(RECEIVE, vec![json!(page.server), json!(key), json!(digest)])
        .await
        .context("the page did not start receiving")?;
    // Polled, not one long request: the driver cuts a request that takes more
    // than a couple of minutes, and a film takes longer than that.
    let deadline = started + wait;
    let result = loop {
        let v = page
            .driver
            .execute("return window.recvResult;", vec![])
            .await
            .context("ask the tab how it went")?
            .json()
            .clone();
        if !v.is_null() {
            break v;
        }
        if Instant::now() >= deadline {
            let phase = page.phase().await;
            bail!(
                "chrome never received {size} bytes from the window (waited {wait:?})\n\
                 --- the tab was at ---\n{phase}\n--- the window said ---\n{}",
                app.transcript()
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    if let Some(e) = result.get("error") {
        bail!("the tab failed: {e}\n--- the window said ---\n{}", app.transcript());
    }
    eprintln!("[e2e] chrome got {size} bytes in {:?}: {result}", started.elapsed());

    match want {
        Some(want) => assert_eq!(result["sha"], json!(hex(&want)), "received data differs"),
        None => {
            assert_eq!(result["size"].as_u64(), Some(size), "the file is not the size it was: {result}");
            let moved = result["relayBytes"].as_u64().unwrap_or(0) + result["directBytes"].as_u64().unwrap_or(0);
            assert!(moved >= size, "fewer bytes moved than the file has: {result}");
        }
    }
    let _ = (&app, page.close().await);
    Ok(())
}
