//! The sending side of a transfer, for one receiver.
//!
//! A transfer worker per receiver (`serve_peer`) answers what the receiver
//! asks for. For the whole file it offers the transports: the relay (one
//! upload worker for all receivers, fountain coded) and a WebRTC data channel
//! (a worker of its own per receiver, plus one that reads ranges for it).

use std::{collections::{HashMap, HashSet}, future::Future, path::PathBuf, pin::Pin, sync::{Arc, Mutex}};

use anyhow::{Result, bail, ensure};
use bitmule_client_common::{blockio::{RangeData, read_blocks, read_ranges}, fountain, transfer::Transfer};
use bitmule_client_native::crypto::{BulkKey, CommitmentHasher};
use bitmule_client_native::udp::{self, BytesAssembler, UdpConfig};
use bitmule_core::{
    ReceiverId, SessionId, Token,
    protocol::websocket::{Peer2Peer, PeerCaps, TransferManifest, TransferType},
};
use bytes::Bytes;
use futures_util::stream::FuturesOrdered;
use futures_util::StreamExt;
use tokio::{io::{AsyncRead, AsyncReadExt}, sync::{mpsc, watch}, task::JoinHandle};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{info, warn};

use bitmule_client_native::rtc::{self, ChannelEvent, DataChannel};

use super::{OnSendEvent, Options, SendEvent, Server, Span, dcproto, peer::PeerLink};

/// Size of one `InlineData` piece. Stays well below the server's
/// WebSocket message limit.
const INLINE_PIECE: usize = 64 * 1024;
/// Frames queued between the encoder and the upload (the demo's packet queue).
const UPLOAD_QUEUE: usize = 1024;

/// What every receiver's worker needs.
pub struct Context {
    server: Server,
    our_id: ReceiverId,
    session_id: SessionId,
    relay_token: Token,
    manifest: TransferManifest,
    transfer: Arc<Transfer>,
    options: Options,
    relay: RelayTask,
    events: OnSendEvent,
}

impl Context {
    pub fn new(
        server: Server,
        our_id: ReceiverId,
        session_id: SessionId,
        relay_token: Token,
        manifest: TransferManifest,
        transfer: Transfer,
        options: Options,
        events: OnSendEvent,
    ) -> Self {
        Context {
            server, our_id, session_id, relay_token, manifest,
            transfer: Arc::new(transfer),
            options,
            relay: RelayTask::default(),
            events,
        }
    }
}

/// The one upload to the relay, shared by all receivers. Aborted on drop.
#[derive(Default)]
struct RelayTask(std::sync::Mutex<Option<JoinHandle<()>>>);

impl RelayTask {
    /// Start the upload unless one is already running. An upload that has
    /// *ended* — the relay drops it when the last receiver leaves, or the proxy
    /// in front closes it after the sender has been idle 30 s — does not count:
    /// a receiver that comes later gets a fresh one, so the share outlives the
    /// receiver that first woke it.
    fn start_once(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut handle = self.0.lock().unwrap();
        let running = handle.as_ref().is_some_and(|h| !h.is_finished());
        if !running {
            *handle = Some(tokio::spawn(task));
        }
    }
}
impl Drop for RelayTask {
    fn drop(&mut self) {
        if let Some(handle) = self.0.lock().unwrap().take() {
            handle.abort();
        }
    }
}

/// A data channel to one receiver and the worker that serves its requests.
struct Webrtc {
    channel: DataChannel,
    /// Ranges the receiver asked for, for the worker that reads them.
    requests: mpsc::Sender<(u64, u64)>,
}

/// Serve one receiver until it says it is done.
pub async fn serve_peer(ctx: Arc<Context>, id: ReceiverId, peer_caps: PeerCaps, app: PeerLink, signaling: PeerLink, udp: PeerLink) -> Result<()> {
    let PeerLink { tx, mut rx } = app;
    let receiver = id.as_hex().chars().take(8).collect::<String>();
    (ctx.events)(SendEvent::Connected { receiver: receiver.clone() });
    let size = ctx.manifest.transfer_size;
    let mut signaling = Some(signaling);
    let mut udp = Some(udp);
    let mut webrtc: Option<Webrtc> = None;
    let relay_offered = ctx.options.relay && peer_caps.contains(PeerCaps::RELAY);
    let udp_offered = ctx.options.udp && peer_caps.contains(PeerCaps::UDP);
    // UDP goes first; relay and WebRTC are started when it does not work out
    let mut udp_task: Option<AbortOnDrop<Result<()>>> = None;
    let mut fallback_due = false;

    tx.send(Peer2Peer::Manifest(ctx.manifest.clone())).await?;
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some(message) = message else { bail!("receiver went away") };
                match message {
                    Peer2Peer::Get { start, end } if start == 0 && end == size && size > 0 => {
                        match udp.take() {
                            Some(link) if udp_offered => {
                                let ctx = ctx.clone();
                                udp_task = Some(AbortOnDrop(tokio::spawn(async move { udp_upload(&ctx, link).await })));
                            }
                            _ => fallback_due = true,
                        }
                    }
                    Peer2Peer::Get { start, end } => {
                        ensure!(start <= end && end <= size, "get range outside the transfer");
                        let mut pos = start;
                        while pos < end {
                            let len = INLINE_PIECE.min((end - pos) as usize);
                            let data = ctx.transfer.read_at(pos, len).await?;
                            ensure!(!data.is_empty(), "get range past the end of the data");
                            tx.send(Peer2Peer::InlineData { start: pos, data: data.clone() }).await?;
                            pos += data.len() as u64;
                        }
                    }
                    Peer2Peer::Complete => {
                        (ctx.events)(SendEvent::Done { receiver });
                        return Ok(());
                    }
                    // an early UDP hello that arrived on the app side: not ours to handle
                    Peer2Peer::UdpHello(_) => {}
                    Peer2Peer::Progress(bytes) => {
                        (ctx.events)(SendEvent::Progress { receiver: receiver.clone(), bytes: bytes.min(size), total: size });
                    }
                    _ => bail!("unexpected message from receiver"),
                }
            }
            result = async { (&mut udp_task.as_mut().unwrap().0).await }, if udp_task.is_some() => {
                udp_task = None;
                match result {
                    // the receiver has every block; it says so itself in a moment
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        warn!("udp: {e:#}");
                        fallback_due = true;
                    }
                    Err(e) => {
                        warn!("udp worker: {e}");
                        fallback_due = true;
                    }
                }
            }
            event = async { webrtc.as_mut().unwrap().channel.events.recv().await }, if webrtc.is_some() => {
                match event {
                    Some(ChannelEvent::Message(message)) => match dcproto::Message::decode(message)? {
                        dcproto::Message::Get { start, end } => {
                            ensure!(start <= end && end <= size, "get range outside the transfer");
                            let _ = webrtc.as_ref().unwrap().requests.send((start, end)).await;
                        }
                        dcproto::Message::Data { .. } => bail!("receiver sent data"),
                    },
                    Some(ChannelEvent::Segments(_)) => bail!("receiver sent a message in pieces"),
                    Some(ChannelEvent::Open) => {}
                    Some(ChannelEvent::Closed) | None => {
                        // the relay, if this receiver uses it, carries on without the channel
                        ensure!(relay_offered, "data channel closed and there is no relay to fall back on");
                        webrtc = None;
                    }
                }
            }
        }

        if fallback_due {
            fallback_due = false;
            if relay_offered {
                tx.send(Peer2Peer::JoinRelay).await?;
                let relay = ctx.clone();
                ctx.relay.start_once(async move {
                    if let Err(e) = relay_upload(&relay).await {
                        warn!("relay upload: {e}");
                    }
                });
            }
            if ctx.options.webrtc && peer_caps.contains(PeerCaps::WEBRTC) {
                if let Some(signaling) = signaling.take() {
                    let channel = rtc::spawn(rtc::Role::Offerer, ctx.server.stun_addr().await, signaling.tx, signaling.rx).await?;
                    let (requests, ranges) = mpsc::channel(8);
                    tokio::spawn(serve_ranges(ctx.transfer.path().to_path_buf(), size, ranges, channel.send.clone()));
                    webrtc = Some(Webrtc { channel, requests });
                }
            }
            ensure!(relay_offered || webrtc.is_some() || udp_task.is_some(), "no transport in common with the receiver");
        }
    }
}

/// A task that is aborted when this goes away.
pub(super) struct AbortOnDrop<T>(pub(super) JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Send the fountain coded transfer to one receiver over UDP, pass after
/// pass, until the receiver has reported every block. Fails if no path is
/// found or the link dies; then the other transports take over.
///
/// The same pipeline as `relay_upload` (a reader, a few encoders), but the
/// symbols go to the UDP worker, which paces them to the receiver's reports,
/// and a block the receiver has finished is not coded again.
async fn udp_upload(ctx: &Context, link: PeerLink) -> Result<()> {
    let size = ctx.manifest.transfer_size;
    let total = fountain::num_blocks(size);
    let PeerLink { tx: signal_tx, rx: signal_rx } = link;
    let stun = ctx.server.stun_addr().await;
    let udp = udp::connect(
        bitmule_client_native::Role::Sender, ctx.manifest.bulk_key.clone(), stun, signal_tx, signal_rx,
        UdpConfig::default(), BytesAssembler::new(),
    ).await?;
    info!("udp path found, datagrams carry {} bytes of symbol", udp.fragment);

    let mut stats = SendStats::new("udp");
    let encoder = Arc::new(fountain::Encoder::new());
    let mut blocks = read_blocks(ctx.transfer.path().to_path_buf(), size, encoder.block_pool());
    let parallel = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 4);
    let promised = Arc::new(ctx.manifest.block_hashes.clone());
    let mut encoding = FuturesOrdered::new();
    let mut reading = true;
    loop {
        if udp.done.all(total) {
            return Ok(());
        }
        while reading && encoding.len() < parallel {
            match blocks.recv().await {
                Some(block) => {
                    let block = block?;
                    let (encoder, key, promised, done) = (encoder.clone(), ctx.manifest.bulk_key.clone(), promised.clone(), udp.done.clone());
                    encoding.push_back(tokio::task::spawn_blocking(move || -> Result<Vec<Bytes>> {
                        // the receiver has this one
                        if done.contains(block.block_nr) {
                            return Ok(Vec::new());
                        }
                        let encoded = encoder.encode_block(&key, block.block_nr, block.buf, block.len)?;
                        if let Some(&promised) = promised.get(block.block_nr as usize) {
                            ensure!(encoded.hash() == promised, "block {} is not what the manifest promised: the data changed", block.block_nr);
                        }
                        Ok(encoded.frames(block.pass))
                    }));
                }
                None => reading = false,
            }
        }
        let Some(frames) = encoding.next().await else { return Ok(()) };
        for frame in frames?? {
            let payload = fountain::frame_payload(&frame);
            let len = payload.len() as u64;
            if udp.payloads_out.send(payload).await.is_err() {
                bail!("the udp worker stopped");
            }
            stats.sent(len);
        }
    }
}

/// Reads the ranges the receiver asks for over the data channel, a block at
/// a time (`read_ranges`), and sends them as pieces. Ends when either side is
/// dropped.
async fn serve_ranges(path: std::path::PathBuf, size: u64, requests: mpsc::Receiver<(u64, u64)>, send: mpsc::Sender<Bytes>) {
    let mut ranges = read_ranges(path, size, requests);
    let mut stats = SendStats::new("data channel");
    let messages = dcproto::message_pool();
    while let Some(Ok(RangeData { offset, data })) = ranges.recv().await {
        let mut pos = 0;
        while pos < data.len() {
            let end = (pos + dcproto::PIECE).min(data.len());
            let message = dcproto::data_message(&messages, offset + pos as u64, &data[pos..end]);
            if send.send(message).await.is_err() {
                return;
            }
            stats.sent((end - pos) as u64);
            pos = end;
        }
    }
}

/// What a sending task handed on, first to last piece. Logs the figures
/// when the task ends.
struct SendStats {
    what: &'static str,
    span: Span,
    bytes: u64,
}

impl SendStats {
    fn new(what: &'static str) -> Self {
        SendStats { what, span: Span::default(), bytes: 0 }
    }

    fn sent(&mut self, bytes: u64) {
        self.span.mark();
        self.bytes += bytes;
    }
}

impl Drop for SendStats {
    fn drop(&mut self) {
        if let Some(line) = self.span.describe(self.bytes) {
            info!("sent over the {}: {line}", self.what);
        }
    }
}

/// A POST to the relay whose body is whatever is sent into the channel.
fn open_upload(url: String) -> (mpsc::Sender<Result<Bytes, std::io::Error>>, JoinHandle<reqwest::Result<reqwest::Response>>) {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(UPLOAD_QUEUE);
    let post = tokio::spawn(
        bitmule_client_native::nic::http_client().post(url).body(reqwest::Body::wrap_stream(ReceiverStream::new(rx))).send()
    );
    (tx, post)
}

/// The upload body of a streaming transfer, kept replaceable: the relay (or a
/// proxy in front of it) closes an upload whose sender delivered nothing for a
/// while — which is exactly what a drain, or a pause between repair passes,
/// looks like. The frames that were already coded must still go out, so a
/// closed body is replaced with a fresh POST instead of failing the transfer.
struct Upload {
    url: String,
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
    post: JoinHandle<reqwest::Result<reqwest::Response>>,
}

impl Upload {
    fn open(url: &str) -> Self {
        let (tx, post) = open_upload(url.to_string());
        Upload { url: url.to_string(), tx, post }
    }

    /// Hand one frame to the relay, reopening the body if it was closed.
    async fn frame(&mut self, frame: Bytes) -> Result<()> {
        if self.tx.send(Ok(frame.clone())).await.is_ok() {
            return Ok(());
        }
        info!("the relay closed the upload; opening another");
        *self = Upload::open(&self.url.clone());
        ensure!(self.tx.send(Ok(frame)).await.is_ok(), "the relay closed the upload twice");
        Ok(())
    }
}

/// Upload the fountain coded transfer, pass after pass, until aborted. The
/// relay holds the upload back while no receiver is connected.
///
/// A pipeline, as in `raptor-demo`: a reader thread (io_uring on Linux)
/// reads blocks ahead into pooled buffers, a few encoders work on them in
/// parallel on blocking threads (their output stays in order), and the
/// frames, which are pooled buffers too, go to the relay as they are.
async fn relay_upload(ctx: &Context) -> Result<()> {
    let size = ctx.manifest.transfer_size;
    let url = ctx.server.http(&format!(
        "/session/{}/{}?token={}",
        ctx.session_id.as_hex(), ctx.our_id.as_hex(), ctx.relay_token.as_hex(),
    ));

    let (tx, post) = open_upload(url);

    // the frames count, repair symbols included, so this is wire bytes
    let mut stats = SendStats::new("relay");
    let encoder = Arc::new(fountain::Encoder::new());
    let mut blocks = read_blocks(ctx.transfer.path().to_path_buf(), size, encoder.block_pool());
    let parallel = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 4);

    let mut encoding = FuturesOrdered::new();
    let mut reading = true;
    // what the manifest promised each block would be: the staged copy must not change
    let promised = Arc::new(ctx.manifest.block_hashes.clone());
    loop {
        // keep the encoders busy, then send what is ready
        while reading && encoding.len() < parallel {
            match blocks.recv().await {
                Some(block) => {
                    let block = block?;
                    let (encoder, key, promised) = (encoder.clone(), ctx.manifest.bulk_key.clone(), promised.clone());
                    encoding.push_back(tokio::task::spawn_blocking(move || -> Result<Vec<Bytes>> {
                        let encoded = encoder.encode_block(&key, block.block_nr, block.buf, block.len)?;
                        if let Some(&promised) = promised.get(block.block_nr as usize) {
                            ensure!(encoded.hash() == promised, "block {} is not what the manifest promised: the data changed", block.block_nr);
                        }
                        Ok(encoded.frames(block.pass))
                    }));
                }
                None => reading = false,
            }
        }
        let Some(frames) = encoding.next().await else { return Ok(()) };
        for frame in frames?? {
            let len = frame.len() as u64;
            if tx.send(Ok(frame)).await.is_err() {
                // the upload ended; see why
                bail!("relay closed the upload: {:?}", post.await?.map(|r| r.status()));
            }
            stats.sent(len);
        }
    }
}

/// Pass 0 notes the hash of block `nr`; later passes must find the same.
fn record_or_check_hash(hashes: &mut Vec<u64>, pass: u32, nr: u32, hash: u64) -> Result<()> {
    if pass == 0 {
        // the blocks of a pass are coded in parallel, so they can finish out of order
        if hashes.len() <= nr as usize {
            hashes.resize(nr as usize + 1, 0);
        }
        hashes[nr as usize] = hash;
        return Ok(());
    }
    match hashes.get(nr as usize) {
        Some(&first) if first == hash => Ok(()),
        Some(_) => bail!("block {nr} changed between pass 0 and pass {pass}: the source did not give the same bytes twice"),
        None => bail!("block {nr} did not exist on the first pass"),
    }
}

// ---- streaming transfers ---------------------------------------------------
//
// For data whose size and hash are not known until it has all been read. The
// bulk key exists from the start, so the fountain code sends the data as it is
// read; only what needs the whole data comes after it: the size, the hash, and
// with them the manifest. A receiver recognizes a streaming sender by `JoinRelay`
// arriving before any `Manifest`; the sender then ends the transfer with
// `Manifest` and `Checksum`. Normal transfers are not touched by any of this.
//
// A repair pass needs the data again, so the source must be restartable: it
// is opened once per pass.

pub type Reader = Box<dyn AsyncRead + Send + Unpin>;
type OpenFuture = Pin<Box<dyn Future<Output = std::io::Result<Reader>> + Send>>;

/// Where a streaming transfer's data comes from.
pub enum StreamSource {
    /// Opened again for every pass: a file that is still growing, an archive
    /// generated on demand. Every pass has to produce the same bytes.
    Restartable(Box<dyn Fn() -> OpenFuture + Send + Sync>),
    /// Can be read once (a pipe). What is read is kept in a temporary file,
    /// which then serves the later passes.
    OneShot(Mutex<Option<Reader>>),
    /// A pipe read once, kept in the file at this path instead of a temporary
    /// one. The file outlives the transfer, so a receiver that connects later
    /// is served from it — and so is the person who sent it: a converter's
    /// output is a file they can keep.
    OneShotKeeping(Mutex<Option<Reader>>, PathBuf),
}

impl StreamSource {
    pub fn restartable<F, Fut>(open: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::io::Result<Reader>> + Send + 'static,
    {
        StreamSource::Restartable(Box::new(move || Box::pin(open())))
    }

    pub fn one_shot(reader: impl AsyncRead + Send + Unpin + 'static) -> Self {
        StreamSource::OneShot(Mutex::new(Some(Box::new(reader))))
    }

    /// A pipe whose bytes are also kept in the file at `path`: the later
    /// passes read it from there, and the file is still there when the
    /// transfer is over, so a second receiver can be served from it and the
    /// sender has something to keep.
    pub fn one_shot_keeping(reader: impl AsyncRead + Send + Unpin + 'static, path: impl Into<PathBuf>) -> Self {
        StreamSource::OneShotKeeping(Mutex::new(Some(Box::new(reader))), path.into())
    }
}

/// What the sender knows about a streaming transfer before it starts.
pub struct StreamInfo {
    pub typ: TransferType,
    /// What the receiver saves it as.
    pub name: Option<String>,
    /// The size, if the caller has an idea: only for the progress totals
    /// until the real one is known. The transfer does not depend on it.
    pub size_hint: Option<u64>,
}

impl StreamInfo {
    /// One file (or any single stream) called `name`.
    pub fn file(name: impl Into<String>) -> Self {
        StreamInfo { typ: TransferType::SingleFile { compression: None }, name: Some(name.into()), size_hint: None }
    }
}

/// What the end of the data adds: the manifest, now with the size, and the checksum.
pub struct Finished {
    manifest: TransferManifest,
    checksum: [u8; 32],
}

pub struct StreamContext {
    server: Server,
    our_id: ReceiverId,
    session_id: SessionId,
    relay_token: Token,
    options: Options,
    events: OnSendEvent,
    key: BulkKey,
    info: StreamInfo,
    source: StreamSource,
    /// Backs a one-shot source (kept while the transfer runs).
    spool: Option<Spool>,
    finished: watch::Sender<Option<Arc<Finished>>>,
    /// Set when the upload failed (say, the source changed between passes).
    failed: watch::Sender<Option<String>>,
    /// The receivers served now and what each has: how far it has got, and
    /// which blocks it could not decode. The upload codes for these, so it
    /// stops when the last missing block has been sent — not on a timeout.
    peers: Mutex<HashMap<ReceiverId, Peer>>,
    /// Told whenever `peers` changes (a receiver joins, reports, asks, leaves).
    peers_changed: watch::Sender<u64>,
    /// The upload to the relay, one for all receivers.
    producer: RelayTask,
}

/// What one receiver of a streaming transfer has told us.
#[derive(Default, Clone)]
struct Peer {
    /// Bytes of the data it has decoded so far.
    got: u64,
    /// Blocks it asked for again since the last pass coded them.
    need: Vec<u32>,
}

impl StreamContext {
    pub fn new(
        server: Server,
        our_id: ReceiverId,
        session_id: SessionId,
        relay_token: Token,
        info: StreamInfo,
        source: StreamSource,
        key: BulkKey,
        options: Options,
        events: OnSendEvent,
    ) -> Result<Self> {
        let spool = match &source {
            StreamSource::OneShot(_) => Some(Spool::temporary()?),
            StreamSource::OneShotKeeping(_, path) => Some(Spool::keeping(path.clone())?),
            StreamSource::Restartable(_) => None,
        };
        Ok(StreamContext {
            server, our_id, session_id, relay_token, options, events, info, source, spool,
            key,
            finished: watch::channel(None).0,
            failed: watch::channel(None).0,
            peers: Mutex::default(),
            peers_changed: watch::channel(0).0,
            producer: RelayTask::default(),
        })
    }

    /// A receiver is being served from now on.
    fn peer_joined(&self, id: ReceiverId) {
        self.peers.lock().unwrap().entry(id).or_default();
        self.peers_changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// That receiver has gone (or is done): it no longer decides what is coded.
    fn peer_left(&self, id: ReceiverId) {
        self.peers.lock().unwrap().remove(&id);
        self.peers_changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// How far that receiver has got, in bytes decoded.
    fn peer_got(&self, id: ReceiverId, bytes: u64) {
        if let Some(peer) = self.peers.lock().unwrap().get_mut(&id) {
            peer.got = peer.got.max(bytes);
        }
        self.peers_changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// The blocks that receiver could not decode and wants coded again.
    fn peer_needed(&self, id: ReceiverId, blocks: Vec<u32>) {
        if let Some(peer) = self.peers.lock().unwrap().get_mut(&id) {
            peer.need = blocks;
        }
        self.peers_changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Whether anybody is listening at all: with the last receiver gone there
    /// is nothing left to code for.
    fn served(&self) -> bool {
        !self.peers.lock().unwrap().is_empty()
    }

    /// The blocks some receiver asked for again, taken off its list: one pass
    /// codes them. `None` — nobody asked — ends the upload, or lets it wait.
    fn asked_for(&self) -> Option<Vec<u32>> {
        let mut wanted: Vec<u32> = Vec::new();
        for peer in self.peers.lock().unwrap().values_mut() {
            wanted.append(&mut peer.need);
        }
        if wanted.is_empty() {
            return None;
        }
        wanted.sort_unstable();
        wanted.dedup();
        Some(wanted)
    }

    /// The size once it is known, else the caller's idea of it, else 0.
    fn total(&self) -> u64 {
        match &*self.finished.borrow() {
            Some(done) => done.manifest.transfer_size,
            None => self.info.size_hint.unwrap_or(0),
        }
    }

    async fn open(&self, pass: u32) -> std::io::Result<Reader> {
        match &self.source {
            StreamSource::Restartable(open) => open().await,
            StreamSource::OneShot(reader) | StreamSource::OneShotKeeping(reader, _) if pass == 0 => reader
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| std::io::Error::other("a one-shot source can only be read once")),
            StreamSource::OneShot(_) | StreamSource::OneShotKeeping(..) => {
                let spool = self.spool.as_ref().expect("one-shot sources have a spool");
                Ok(Box::new(tokio::fs::File::open(&spool.path).await?))
            }
        }
    }
}

/// What a one-shot source was read into: every later pass reads it back from
/// here, and a receiver that arrives late is served from the relay copy of it.
struct Spool {
    /// The writing half, held for the whole first pass.
    file: std::fs::File,
    path: PathBuf,
    /// Held only for a temporary spool: dropping it removes the file.
    _temp: Option<tempfile::NamedTempFile>,
}

impl Spool {
    /// A spool nobody asked to keep: it goes when the transfer does.
    fn temporary() -> std::io::Result<Self> {
        let temp = tempfile::NamedTempFile::new()?;
        let file = temp.as_file().try_clone()?;
        let path = temp.path().to_path_buf();
        Ok(Spool { file, path, _temp: Some(temp) })
    }

    /// A spool at a path of the caller's choosing, left behind afterwards.
    fn keeping(path: PathBuf) -> std::io::Result<Self> {
        let file = std::fs::File::create(&path)?;
        Ok(Spool { file, path, _temp: None })
    }
}

/// Fill `buf` from `reader`; fewer bytes than `buf` holds only at the end of the data.
async fn read_full(reader: &mut Reader, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let m = reader.read(&mut buf[n..]).await?;
        if m == 0 {
            break;
        }
        n += m;
    }
    Ok(n)
}

/// The upload of a streaming transfer failed for good; the whole send ends.
#[derive(Debug)]
pub struct UploadFailed(pub String);

impl std::fmt::Display for UploadFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the upload failed: {}", self.0)
    }
}
impl std::error::Error for UploadFailed {}

/// Serve one receiver of a streaming transfer: tell it to take the data from
/// the relay at once, and hand it the manifest and checksum when they exist.
pub async fn serve_stream_peer(ctx: Arc<StreamContext>, id: ReceiverId, peer_caps: PeerCaps, app: PeerLink) -> Result<()> {
    let PeerLink { tx, mut rx } = app;
    let receiver = id.as_hex().chars().take(8).collect::<String>();
    (ctx.events)(SendEvent::Connected { receiver: receiver.clone() });
    ensure!(
        ctx.options.relay && peer_caps.contains(PeerCaps::RELAY),
        "a streaming transfer goes over the relay, and one side does not use it"
    );

    tx.send(Peer2Peer::JoinRelay).await?;
    // What a receiver can be told before a byte has been read: the block size,
    // the key, the name and the size the caller claims. It can then open its
    // output and decode as the bytes come, instead of keeping the ciphertext
    // until the last of it has arrived. The manifest that follows the data is
    // the final word — the real size and the block hashes — and this one is a
    // promise: a file that grows or shrinks while it is sent fails there.
    if let Some(size) = ctx.info.size_hint.filter(|size| *size > 0) {
        let announced = TransferManifest {
            transfer_typ: ctx.info.typ.clone(),
            block_size: fountain::BLOCK_PLAIN as u32,
            transfer_size: size,
            bulk_key: ctx.key.clone(),
            block_hashes: Vec::new(),
            name: ctx.info.name.clone(),
        };
        tx.send(Peer2Peer::Manifest(announced)).await?;
    }
    ctx.peer_joined(id);
    // However this ends — complete, gone, failed — the receiver stops counting
    // as one to code for.
    let _served = Served(ctx.clone(), id);
    let upload = ctx.clone();
    ctx.producer.start_once(async move {
        if let Err(e) = stream_upload(&upload).await {
            warn!("streaming upload: {e:#}");
            upload.failed.send_replace(Some(format!("{e:#}")));
        }
    });

    let mut finished = ctx.finished.subscribe();
    let mut failed = ctx.failed.subscribe();
    let mut told = false;
    loop {
        if !told {
            let done = finished.borrow_and_update().clone();
            if let Some(done) = done {
                tx.send(Peer2Peer::Manifest(done.manifest.clone())).await?;
                tx.send(Peer2Peer::Checksum(done.checksum)).await?;
                told = true;
            }
        }
        tokio::select! {
            changed = finished.changed(), if !told => {
                ensure!(changed.is_ok(), "the transfer ended");
            }
            _ = failed.changed() => {
                let why = failed.borrow().clone().unwrap_or_default();
                return Err(UploadFailed(why).into());
            }
            message = rx.recv() => match message {
                None => bail!("receiver went away"),
                Some(Peer2Peer::Complete) => {
                    (ctx.events)(SendEvent::Done { receiver });
                    return Ok(());
                }
                Some(Peer2Peer::Progress(bytes)) => {
                    ctx.peer_got(id, bytes);
                    let total = ctx.total();
                    (ctx.events)(SendEvent::Progress { receiver: receiver.clone(), bytes: if total > 0 { bytes.min(total) } else { bytes }, total });
                }
                // the blocks it could not decode: the upload codes those again
                Some(Peer2Peer::Need(blocks)) => ctx.peer_needed(id, blocks),
                // signaling and the like: there is no data channel in a streaming transfer
                Some(_) => {}
            }
        }
    }
}

/// A receiver on the upload's list, for as long as it is served.
struct Served(Arc<StreamContext>, ReceiverId);

impl Drop for Served {
    fn drop(&mut self) {
        self.0.peer_left(self.1);
    }
}

/// Read the source, code it and upload it as it comes, then go on with repair
/// passes until aborted. The first pass also computes the hash and finds the
/// size; once it is through, `finished` is set.
async fn stream_upload(ctx: &StreamContext) -> Result<()> {
    let url = ctx.server.http(&format!(
        "/session/{}/{}?token={}",
        ctx.session_id.as_hex(), ctx.our_id.as_hex(), ctx.relay_token.as_hex(),
    ));
    let mut upload = Upload::open(&url);
    let mut stats = SendStats::new("relay");
    let encoder = Arc::new(fountain::Encoder::new());
    let parallel = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 4);
    let spool = match &ctx.spool {
        Some(spool) => Some(Arc::new(spool.file.try_clone()?)),
        None => None,
    };

    // A restarted upload — a receiver that arrived after the first pass, or
    // one that has been waiting since — does not read the source again: the
    // relay holds all of it, and the first pass is what said what the data
    // is. What is left for the upload to do is answer questions about blocks
    // that did not decode, and those come from the spool or the source.
    let resumed = ctx.finished.borrow().clone();
    let mut hasher = if resumed.is_some() { None } else { Some(CommitmentHasher::new()) };
    let mut size = resumed.as_ref().map_or(0, |done| done.manifest.transfer_size);
    // The hash of every block as coded, noted on the first pass and held to on
    // the others. A repair symbol of a pass is made from the block read again
    // and encrypted under the same key and nonce as before: if the source gave
    // other bytes this time, the two encryptions would give away the XOR of
    // the two plaintexts (and the authentication key). So any change is fatal.
    let hashes: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(
        resumed.as_ref().map(|done| done.manifest.block_hashes.clone()).unwrap_or_default(),
    ));
    // The first pass codes the whole data once. After that the relay holds all
    // of it and every receiver reads it at its own pace: there is nothing to
    // code unless a receiver says a block did not decode. So a later pass codes
    // only the blocks that were asked for, and the upload ends as soon as
    // nobody is left to ask — when the last missing block has been sent.
    let mut pass = if resumed.is_some() { 1 } else { 0 };
    let mut told_bytes = 0u64;
    // A one-shot source can only be read once: with the last receiver gone
    // mid-pass the data still has to be read to the end, or the spool holds a
    // prefix, no manifest is ever made, and every receiver that comes later
    // finds the source used up ("a one-shot source can only be read once").
    // So such a pass is drained: read, coded and hashed as usual, the frames
    // only not sent — a receiver that arrives afterwards is served from the
    // spool by the repair passes.
    let drainable = ctx.spool.is_some();
    let mut draining = false;
    // A resumed upload — one woken by a receiver that came after the data was
    // read, or after a drain — starts by coding the whole data once: the relay
    // keeps nothing, so a receiver that just joined holds none of it and has
    // nothing to ask for until it has seen some frames. After that pass only
    // what a receiver asks for is coded again.
    let mut full_pass_pending = resumed.is_some();
    loop {
        if !ctx.served() && !(pass == 0 && drainable) {
            return Ok(()); // the last receiver has gone
        }
        // nothing to code again and nobody to ask: with the first pass done,
        // the upload has nothing to do until a receiver says a block is missing
        if pass > 0 && resumed.is_some() && size == 0 {
            return Ok(());
        }
        let wanted: Option<HashSet<u32>> = if pass == 0 || full_pass_pending {
            None
        } else {
            let mut asked = ctx.asked_for();
            if asked.is_none() {
                // Nobody asked. Wait for a question, or for the last receiver
                // to go, instead of coding passes nobody wants.
                let mut changed = ctx.peers_changed.subscribe();
                loop {
                    if !ctx.served() {
                        return Ok(());
                    }
                    if let Some(blocks) = ctx.asked_for() {
                        asked = Some(blocks);
                        break;
                    }
                    tokio::select! {
                        woken = changed.changed() => {
                            woken.map_err(|_| anyhow::anyhow!("the upload ended"))?;
                        }
                        closed = &mut upload.post => {
                            // the relay drops an upload that sends nothing: with
                            // the data all there is to send, that is the end
                            if let Ok(Ok(response)) = closed {
                                info!("relay closed the idle upload: {}", response.status());
                            }
                            return Ok(());
                        }
                    }
                }
            }
            asked.map(|blocks| blocks.into_iter().collect())
        };
        // no list of blocks: this pass codes the whole data, sources and repairs
        let with_source = wanted.is_none();
        let mut reader = ctx.open(pass).await?;
        let mut encoding = FuturesOrdered::new();
        let (mut block_nr, mut offset) = (0u32, 0u64);
        let mut ended = false;
        loop {
            // keep the encoders busy, then send what is ready
            while !ended && encoding.len() < parallel {
                let mut buf = encoder.block_buffer();
                let len = read_full(&mut reader, &mut buf[..fountain::BLOCK_PLAIN]).await?;
                if len == 0 {
                    ended = true;
                    break;
                }
                ended = len < fountain::BLOCK_PLAIN;
                if let Some(hasher) = hasher.as_mut() {
                    hasher.update(&buf[..len]);
                }
                // a pass that only answers questions codes nothing else
                if let Some(wanted) = &wanted {
                    if !wanted.contains(&block_nr) {
                        block_nr += 1;
                        offset += len as u64;
                        continue;
                    }
                }
                let (encoder, key) = (encoder.clone(), ctx.key.clone());
                let (nr, at) = (block_nr, offset);
                // the first pass of a one-shot source is what the later passes read back
                let keep = if pass == 0 { spool.clone() } else { None };
                // A pass that codes everything is numbered as the first one: the
                // source symbols are the data itself, and a receiver that holds
                // none of it cannot rebuild a block from repair symbols alone.
                let numbering = if with_source { 0 } else { pass };
                let hashes = hashes.clone();
                encoding.push_back(tokio::task::spawn_blocking(move || -> Result<Vec<Bytes>> {
                    if let Some(file) = keep {
                        fountain::write_all_at(&file, &buf[..len], at)?;
                    }
                    let encoded = encoder.encode_block(&key, nr, buf, len)?;
                    record_or_check_hash(&mut hashes.lock().unwrap(), pass, nr, encoded.hash())?;
                    Ok(encoded.frames(numbering))
                }));
                block_nr += 1;
                offset += len as u64;
            }
            let Some(frames) = encoding.next().await else { break };
            let frames = frames??;
            if !ctx.served() {
                if !(pass == 0 && drainable) {
                    return Ok(()); // the last receiver left mid-pass
                }
                if !draining {
                    draining = true;
                    info!("no receiver left: reading the rest into the spool for whoever comes next");
                }
            } else if draining {
                draining = false; // a receiver is back: send again
            }
            for frame in frames {
                if draining {
                    continue;
                }
                let len = frame.len() as u64;
                upload.frame(frame).await?;
                stats.sent(len);
            }
            // A first pass over a big file is a long silence otherwise: say how
            // far it has got, so a pass that crawls is visible while it does.
            if pass == 0 && offset - told_bytes >= 4 << 20 {
                told_bytes = offset;
                match ctx.info.size_hint {
                    Some(total) if total > 0 => info!("streaming: {} MiB of {} MiB coded", offset >> 20, total >> 20),
                    _ => info!("streaming: {} MiB coded", offset >> 20),
                }
            }
        }

        full_pass_pending = false;
        if pass == 0 {
            size = offset;
            let checksum = hasher.take().expect("hashed on the first pass").finalize(&ctx.key);
            let block_hashes = std::mem::take(&mut *hashes.lock().unwrap());
            // the same list is what later passes are held to
            let manifest = TransferManifest {
                transfer_typ: ctx.info.typ.clone(),
                block_size: fountain::BLOCK_PLAIN as u32,
                transfer_size: size,
                bulk_key: ctx.key.clone(),
                block_hashes: if block_hashes.len() <= fountain::MAX_MANIFEST_HASHES { block_hashes.clone() } else { Vec::new() },
                name: ctx.info.name.clone(),
            };
            *hashes.lock().unwrap() = block_hashes;
            ctx.finished.send_replace(Some(Arc::new(Finished { manifest, checksum })));
            // whoever woke this run holds none of it: code the whole data once
            if draining {
                full_pass_pending = true;
            }
            if size == 0 {
                return Ok(()); // no blocks, nothing to repair
            }
        } else {
            ensure!(offset == size, "the source gave {offset} bytes on pass {pass}, {size} on the first");
        }
        pass += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::record_or_check_hash;

    #[test]
    fn later_passes_must_find_the_blocks_of_the_first() {
        let mut hashes = Vec::new();
        // blocks of the first pass finish in any order
        for (nr, hash) in [(1u32, 11u64), (0, 10), (2, 12)] {
            record_or_check_hash(&mut hashes, 0, nr, hash).unwrap();
        }
        assert_eq!(hashes, [10, 11, 12]);

        for pass in 1..4 {
            for (nr, hash) in [(0u32, 10u64), (1, 11), (2, 12)] {
                record_or_check_hash(&mut hashes, pass, nr, hash).unwrap();
            }
        }
        // a source that gave other bytes this time
        let err = record_or_check_hash(&mut hashes, 4, 1, 99).unwrap_err().to_string();
        assert!(err.contains("block 1 changed"), "{err}");
        // or more of them
        assert!(record_or_check_hash(&mut hashes, 4, 3, 13).is_err());
    }
}
