#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

slint::slint! {
    import { Button, LineEdit, VerticalBox, HorizontalBox, CheckBox } from "std-widgets.slint";

    export component AppWindow inherits Window {
        in property <string> version: "";
        in-out property <string> server_url: "";
        in-out property <string> remote_url: "";
        in-out property <string> local_addr: "";
        in-out property <string> username: "";
        in-out property <string> password: "";
        in-out property <string> secret_key: "";
        in-out property <bool> show_password: false;
        in-out property <bool> show_secret: false;
        in-out property <string> status: "Stopped";
        in-out property <string> server_message: "";
        in-out property <bool> is_running: false;
        in-out property <bool> is_connected: false;
        in-out property <bool> show_update: false;
        in-out property <bool> adblock: true;
        in-out property <bool> tun_mode: false;
        in-out property <bool> is_repairing: false;

        callback request_start();
        callback request_stop();
        callback request_save();
        callback request_update();
        callback request_repair();
        callback adblock_toggled(bool);
        callback tun_toggled(bool);

        title: "voe client " + root.version;
        width: 550px;
        height: 820px;
        background: #1e1e1e;

        Flickable {
            VerticalBox {
                padding: 40px;
                spacing: 25px;
                alignment: center;

                Text {
                    text: "Proxy Configuration";
                    color: #ffffff;
                    font-size: 22px;
                    horizontal-alignment: center;
                }

                VerticalBox {
                    spacing: 5px;
                    Text {
                        text: "Server URL";
                        color: root.remote_url == "" ? #aaa : #555;
                    }
                    LineEdit {
                        enabled: root.remote_url == "";
                        text: root.server_url;
                        edited(text) => { root.server_url = text; }
                    }
                }

                VerticalBox {
                    spacing: 5px;
                    Text { text: "Remote URL (optional - get server url from here)"; color: #aaa; font-size: 11px; wrap: word-wrap; }
                    LineEdit { text: root.remote_url; edited(text) => { root.remote_url = text; } }
                }

                VerticalBox {
                    spacing: 5px;
                    Text { text: "Local SOCKS Listen Address (leave empty to disable)"; color: #aaa; font-size: 12px; wrap: word-wrap; }
                    LineEdit { text: root.local_addr; edited(text) => { root.local_addr = text; } }
                }

                CheckBox {
                    text: "VPN mode (capture all traffic, needs admin/root)";
                    checked <=> root.tun_mode;
                    toggled => { root.tun_toggled(self.checked); }
                }

                Text { text: "Username"; color: #aaa; }
                LineEdit { text: root.username; edited(text) => { root.username = text; } }

                HorizontalBox {
                    spacing: 10px;
                    VerticalBox {
                        spacing: 2px;
                        Text { text: "Password"; color: #aaa; font-size: 12px; }
                        LineEdit {
                            text <=> root.password;
                            input-type: root.show_password ? InputType.text : InputType.password;
                        }
                    }
                    Button {
                        text: root.show_password ? "Hide" : "Show";
                        width: 60px;
                        clicked => { root.show_password = !root.show_password; }
                    }
                }

                HorizontalBox {
                    spacing: 10px;
                    VerticalBox {
                        spacing: 2px;
                        Text { text: "Secret Key (32 chars)"; color: #aaa; font-size: 12px; }
                        LineEdit {
                            text <=> root.secret_key;
                            input-type: root.show_secret ? InputType.text : InputType.password;
                        }
                    }
                    Button {
                        text: root.show_secret ? "Hide" : "Show";
                        width: 60px;
                        clicked => { root.show_secret = !root.show_secret; }
                    }
                }

                CheckBox {
                    text: "Ad blocker";
                    checked <=> root.adblock;
                    toggled => { root.adblock_toggled(self.checked); }
                }

                Text {
                    text: "Status: " + root.status;
                    color: root.is_connected ? #00ff00 : #ff4444;
                    horizontal-alignment: center;
                    font-size: 16px;
                }

                if root.server_message != "" : Text {
                    text: root.server_message;
                    color: #ffb347;
                    wrap: word-wrap;
                    horizontal-alignment: center;
                    font-size: 14px;
                }

                if root.show_update : Button {
                    text: "Update Now";
                    width: 150px;
                    clicked => { root.request_update(); }
                }

                HorizontalBox {
                    alignment: center;
                    spacing: 20px;
                    Button {
                        text: root.is_running ? "Stop Proxy" : "Start Proxy";
                        width: 150px;
                        enabled: !root.is_repairing;
                        clicked => { if (root.is_running) { root.request_stop(); } else { root.request_start(); } }
                    }
                    Button {
                        text: "Save Config";
                        width: 150px;
                        clicked => { root.request_save(); }
                    }
                }

                Button {
                    text: "Internet does not work!";
                    enabled: !root.is_repairing;
                    clicked => { root.request_repair(); }
                }
            }
        }
    }
}

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use hickory_proto::op::{Message as DnsMessage, MessageType, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType};
use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Duration};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream};
use tun::AbstractDevice;

use voe::mux::{decode_frame, encode_frame, CLOSE, DATA, OPEN, OPEN_OK};
use voe::{ctrl_frame, decode_ctrl, decrypt_data, encode, encrypt_data, ClientConfig, CTRL, VERSION};

type WsStream = tokio_tungstenite::WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
type WsSink = SplitSink<WsStream, Message>;

type StreamMsg = (u8, Vec<u8>);

const PING_EVERY: Duration = Duration::from_secs(5);
const LINK_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKS_FAIL: [u8; 10] = [0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
const SOCKS_REFUSED: [u8; 10] = [0x05, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
const STREAM_STALL_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const TEARDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const CONFIG_PATH: &str = "config-client.yml";
const FIX_FLAG: &str = "--fcon";

const TUN_NAME: &str = "voe0";
const TUN_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const TUN_PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const TUN_MTU: u16 = 1400;

#[cfg(target_os = "windows")]
const UPDATE_URL: &str =
    "https://github.com/fastbrowser/voe-src/releases/latest/download/client-windows-x86_64.exe";
#[cfg(all(target_os = "linux"))]
const UPDATE_URL: &str =
    "https://github.com/fastbrowser/voe-src/releases/latest/download/client-linux-x86_64";
#[cfg(target_os = "macos")]
const UPDATE_URL: &str =
    "https://github.com/fastbrowser/voe-src/releases/latest/download/client-macos-x86_64";

static STOP_AT: StdMutex<Option<Instant>> = StdMutex::new(None);

fn trace(stage: &str) {
    if let Some(t) = *STOP_AT.lock().unwrap() {
        eprintln!("stop +{:?}: {stage}", t.elapsed());
    }
}

static START_AT: StdMutex<Option<Instant>> = StdMutex::new(None);

fn tlog(msg: impl AsRef<str>) {
    let t = START_AT.lock().unwrap().map(|t| t.elapsed());
    eprintln!("[start +{:?}] {}", t.unwrap_or_default(), msg.as_ref());
}

fn mark_stop(source: &str) {
    *STOP_AT.lock().unwrap() = Some(Instant::now());
    trace(source);
}

fn is_outdated(reason: &str) -> bool {
    let lower = reason.to_lowercase();
    lower.contains("outdated") || lower.contains("update")
}

fn blank_config() -> ClientConfig {
    ClientConfig {
        server_url: String::new(),
        local_listen_addr: String::new(),
        username: String::new(),
        password: String::new(),
        secret_key: String::new(),
        remote_url_source: None,
        tun: false,
    }
}

fn load_config_safe(path: &str) -> (ClientConfig, bool) {
    if !std::path::Path::new(path).exists() {
        return (blank_config(), true);
    }
    match fs::read_to_string(path) {
        Ok(contents) => match serde_yaml::from_str::<ClientConfig>(&contents) {
            Ok(cfg) => (cfg, false),
            Err(_) => (blank_config(), true),
        },
        Err(_) => (blank_config(), true),
    }
}

fn save_config(config: &ClientConfig) -> Result<(), String> {
    let yaml = serde_yaml::to_string(config).map_err(|e| format!("Can't save config: {e}"))?;
    fs::write(CONFIG_PATH, yaml).map_err(|e| format!("Can't save config: {e}"))
}

async fn resolve_server_url(config: &ClientConfig) -> String {
    if let Some(url) = &config.remote_url_source {
        let url = url.trim();
        if !url.is_empty() {
            if let Ok(Ok(resp)) = timeout(Duration::from_secs(10), reqwest::get(url)).await {
                if let Ok(text) = resp.text().await {
                    if let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
                        return line.to_string();
                    }
                }
            }
        }
    }
    config.server_url.clone()
}

async fn pin_server(url: &str) -> Option<SocketAddr> {
    let u = url::Url::parse(url).ok()?;
    let port = u.port_or_known_default()?;
    let host = u.host_str()?.to_string();
    tokio::net::lookup_host((host, port))
        .await
        .ok()?
        .find(|a| a.is_ipv4())
}

type Server = (String, SocketAddr);

async fn resolve_pinned(config: &ClientConfig, last: &Option<Server>) -> Option<Server> {
    let url = resolve_server_url(config).await;
    match timeout(Duration::from_secs(5), pin_server(&url)).await {
        Ok(Some(addr)) => Some((url, addr)),
        _ => last.clone(),
    }
}

#[derive(Clone)]
struct Reporter {
    ui: slint::Weak<AppWindow>,
}

impl Reporter {
    fn status(&self, text: impl Into<String>, connected: bool) {
        let text: String = text.into();
        let _ = self.ui.upgrade_in_event_loop(move |ui| {
            ui.set_status(text.into());
            ui.set_is_connected(connected);
        });
    }

    fn message(&self, text: impl Into<String>) {
        let text: String = text.into();
        let outdated = is_outdated(&text);
        let _ = self.ui.upgrade_in_event_loop(move |ui| {
            ui.set_server_message(text.into());
            ui.set_show_update(outdated);
        });
    }

    fn finished(&self) {
        let _ = self.ui.upgrade_in_event_loop(|ui| {
            ui.set_status("Stopped".into());
            ui.set_is_running(false);
            ui.set_is_connected(false);
        });
    }
}

enum ConnectError {
    Fatal(String),
    Failed,
}

struct MuxClient {
    ws_write: Arc<AsyncMutex<WsSink>>,
    routes: Arc<StdMutex<HashMap<u32, mpsc::Sender<StreamMsg>>>>,
    next_id: AtomicU32,
    secret: String,
    dead: watch::Receiver<bool>,
    last_rx: Arc<StdMutex<Instant>>,
    fatal: Arc<StdMutex<Option<String>>>,
    reader: JoinHandle<()>,
    server: Option<Server>,
}

impl MuxClient {
    async fn connect(
        config: &ClientConfig,
        rep: Reporter,
        last: &Option<Server>,
    ) -> Result<Self, ConnectError> {
        let server = if config.tun {
            Some(resolve_pinned(config, last).await.ok_or(ConnectError::Failed)?)
        } else {
            None
        };
        let (server_url, pin) = match &server {
            Some((url, addr)) => (url.clone(), Some(*addr)),
            None => (resolve_server_url(config).await, None),
        };

        let attempt = async {
            match pin {
                Some(addr) => {
                    let tcp = TcpStream::connect(addr).await.ok()?;
                    tcp.set_nodelay(true).ok();
                    tokio_tungstenite::client_async_tls(server_url.as_str(), tcp)
                        .await
                        .ok()
                        .map(|(ws, _)| ws)
                }
                None => connect_async(&server_url).await.ok().map(|(ws, _)| ws),
            }
        };
        let ws = match timeout(Duration::from_secs(10), attempt).await {
            Ok(Some(ws)) => ws,
            _ => return Err(ConnectError::Failed),
        };

        let (mut write, mut read) = ws.split();
        let secret = config.secret_key.clone();

        let auth = format!("{}:{}", config.username, config.password);
        write
            .send(Message::Text(encode(&auth)))
            .await
            .map_err(|_| ConnectError::Failed)?;
        write
            .send(Message::Binary(ctrl_frame(&secret, &format!("hello:{}", VERSION))))
            .await
            .map_err(|_| ConnectError::Failed)?;

        let first = timeout(Duration::from_secs(30), async {
            while let Some(Ok(msg)) = read.next().await {
                if let Message::Binary(enc) = msg {
                    if let Some(text) = decode_ctrl(&secret, &enc) {
                        return Some(text);
                    }
                }
            }
            None
        })
        .await;
        match first {
            Ok(Some(text)) => {
                if text.starts_with("welcome:") {
                } else if let Some(reason) = text.strip_prefix("fatal:") {
                    return Err(ConnectError::Fatal(reason.to_string()));
                } else {
                    return Err(ConnectError::Failed);
                }
            }
            _ => return Err(ConnectError::Failed),
        }

        let routes: Arc<StdMutex<HashMap<u32, mpsc::Sender<StreamMsg>>>> = Arc::new(StdMutex::new(HashMap::new()));
        let last_rx = Arc::new(StdMutex::new(Instant::now()));
        let fatal: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
        let (dead_tx, dead_rx) = watch::channel(false);

        let routes_demux = Arc::clone(&routes);
        let last_rx_demux = Arc::clone(&last_rx);
        let fatal_demux = Arc::clone(&fatal);
        let secret_demux = secret.clone();
        let reader = tokio::spawn(async move {
            while let Some(Ok(msg)) = read.next().await {
                if let Message::Binary(enc) = msg {
                    let Some(raw) = decrypt_data(&secret_demux, &enc) else { continue };
                    let Some((sid, kind, payload)) = decode_frame(&raw) else { continue };
                    *last_rx_demux.lock().unwrap() = Instant::now();

                    if kind == CTRL {
                        let text = String::from_utf8_lossy(payload).into_owned();
                        if let Some(reason) = text.strip_prefix("fatal:") {
                            *fatal_demux.lock().unwrap() = Some(reason.to_string());
                            rep.message(reason);
                        } else if let Some(note) = text.strip_prefix("notice:") {
                            rep.message(note);
                        }
                        continue;
                    }

                    let tx = routes_demux.lock().unwrap().get(&sid).cloned();
                    if let Some(tx) = tx {
                        if timeout(STREAM_STALL_TIMEOUT, tx.send((kind, payload.to_vec()))).await.is_err() {
                            routes_demux.lock().unwrap().remove(&sid);
                        }
                    }
                }
            }
            routes_demux.lock().unwrap().clear();
            let _ = dead_tx.send(true);
        });

        Ok(Self {
            ws_write: Arc::new(AsyncMutex::new(write)),
            routes,
            next_id: AtomicU32::new(1),
            secret,
            dead: dead_rx,
            last_rx,
            fatal,
            reader,
            server,
        })
    }

    async fn send_frame(&self, sid: u32, kind: u8, payload: &[u8]) -> bool {
        let f = encrypt_data(&self.secret, &encode_frame(sid, kind, payload));
        self.ws_write.lock().await.send(Message::Binary(f)).await.is_ok()
    }

    async fn send_ctrl(&self, text: &str) -> bool {
        let f = ctrl_frame(&self.secret, text);
        self.ws_write.lock().await.send(Message::Binary(f)).await.is_ok()
    }

    async fn closed(&self) {
        let mut rx = self.dead.clone();
        loop {
            if *rx.borrow() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    async fn shutdown(&self) {
        let _ = timeout(Duration::from_secs(2), async {
            self.ws_write.lock().await.close().await.ok();
        })
        .await;
        self.reader.abort();
        self.routes.lock().unwrap().clear();
    }

    fn take_fatal(&self) -> Option<String> {
        self.fatal.lock().unwrap().take()
    }

    fn register(&self) -> (u32, mpsc::Receiver<StreamMsg>) {
        let sid = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(256);
        self.routes.lock().unwrap().insert(sid, tx);
        (sid, rx)
    }

    fn deregister(&self, sid: u32) {
        self.routes.lock().unwrap().remove(&sid);
    }
}

type Link = Option<Arc<MuxClient>>;

async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn supervise(
    config: &ClientConfig,
    link_tx: &watch::Sender<Link>,
    stop_rx: &mut watch::Receiver<bool>,
    rep: &Reporter,
    net_lock: &AsyncMutex<()>,
) {
    let mut last_server: Option<Server> = None;
    let mut first_attempt = true;
    let mut fails: u32 = 0;

    loop {
        if *stop_rx.borrow() {
            return;
        }
        rep.status(if first_attempt { "Connecting..." } else { "Reconnecting..." }, false);
        first_attempt = false;

        let result = tokio::select! {
            _ = wait_stop(stop_rx) => return,
            r = MuxClient::connect(config, rep.clone(), &last_server) => r,
        };

        match result {
            Ok(mux) => {
                let mux = Arc::new(mux);
                fails = 0;
                rep.message("");
                last_server = mux.server.clone();
                tlog("link up");
                if config.tun {
                    rep.status("Starting VPN...", false);
                } else {
                    rep.status("Connected", true);
                }
                let _ = link_tx.send(Some(Arc::clone(&mux)));

                let mut tick = tokio::time::interval(PING_EVERY);
                let stopped = loop {
                    tokio::select! {
                        _ = wait_stop(stop_rx) => break true,
                        _ = mux.closed() => break false,
                        _ = tick.tick() => {
                            if mux.last_rx.lock().unwrap().elapsed() > LINK_TIMEOUT {
                                break false;
                            }
                            match timeout(Duration::from_secs(5), mux.send_ctrl("ping")).await {
                                Ok(true) => {}
                                _ => break false,
                            }
                        }
                    }
                };

                trace("link loop exited");
                let _ = link_tx.send(None);
                if !stopped {
                    rep.status("Connection lost", false);
                }
                mux.shutdown().await;
                trace("websocket closed");
                drop(net_lock.lock().await);
                if stopped {
                    return;
                }
                if mux.take_fatal().is_some() {
                    return;
                }
            }
            Err(ConnectError::Fatal(reason)) => {
                rep.message(reason);
                return;
            }
            Err(ConnectError::Failed) => {
                fails += 1;
                if fails >= 3 {
                    rep.message("Can't connect to server, please check the server ip, username, password and secret key.");
                }
            }
        }

        let delay = (1u64 << fails.min(5)).min(30);
        rep.status(format!("Reconnecting in {}s...", delay), false);
        tokio::select! {
            _ = sleep(Duration::from_secs(delay)) => {}
            _ = wait_stop(stop_rx) => return,
        }
    }
}

async fn wait_link(rx: &mut watch::Receiver<Link>) -> Option<Arc<MuxClient>> {
    let f = async {
        loop {
            let cur = rx.borrow().clone();
            if let Some(m) = cur {
                return Some(m);
            }
            if rx.changed().await.is_err() {
                return None;
            }
        }
    };
    timeout(Duration::from_secs(10), f).await.ok().flatten()
}

async fn open_stream(mux: &Arc<MuxClient>, req: &[u8]) -> Option<(u32, mpsc::Receiver<StreamMsg>)> {
    let (sid, mut rx) = mux.register();
    if !mux.send_frame(sid, OPEN, req).await {
        mux.deregister(sid);
        return None;
    }
    match timeout(OPEN_TIMEOUT, rx.recv()).await {
        Ok(Some((OPEN_OK, _))) => Some((sid, rx)),
        _ => {
            mux.send_frame(sid, CLOSE, &[]).await;
            mux.deregister(sid);
            None
        }
    }
}

async fn pump<S>(mux: Arc<MuxClient>, sid: u32, mut rx: mpsc::Receiver<StreamMsg>, stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client_read, mut client_write) = tokio::io::split(stream);
    let mux_up = Arc::clone(&mux);

    let upload = async move {
        let mut buf = [0u8; 8192];
        loop {
            match client_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !mux_up.send_frame(sid, DATA, &buf[..n]).await {
                        break;
                    }
                }
            }
        }
    };
    let download = async move {
        while let Some((kind, payload)) = rx.recv().await {
            match kind {
                DATA => {
                    if client_write.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                CLOSE => return true, // closed by the server
                _ => {}
            }
        }
        false
    };
    let remote_closed = tokio::select! { _ = upload => false, closed = download => closed };
    mux.deregister(sid);
    if !remote_closed {
        mux.send_frame(sid, CLOSE, &[]).await;
    }
}

fn socks_host(req: &[u8]) -> Option<&str> {
    if req.len() < 5 || req[3] != 0x03 {
        return None;
    }
    let end = 5 + req[4] as usize;
    if req.len() < end {
        return None;
    }
    std::str::from_utf8(&req[5..end]).ok()
}

async fn read_socks_request(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.ok()?;
    if head[0] != 0x05 {
        return None;
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await.ok()?;
    stream.write_all(&[0x05, 0x00]).await.ok()?;

    let mut req = vec![0u8; 4];
    stream.read_exact(&mut req).await.ok()?;
    if req[0] != 0x05 || req[1] != 0x01 {
        return None;
    }
    let rest = match req[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let len = stream.read_u8().await.ok()?;
            req.push(len);
            len as usize + 2
        }
        _ => return None,
    };
    let start = req.len();
    req.resize(start + rest, 0);
    stream.read_exact(&mut req[start..]).await.ok()?;
    Some(req)
}

async fn handle_socks(mut stream: TcpStream, mut link_rx: watch::Receiver<Link>, adblock: Arc<AtomicBool>) {
    stream.set_nodelay(true).ok();

    let Ok(Some(req)) = timeout(SOCKS_HANDSHAKE_TIMEOUT, read_socks_request(&mut stream)).await else {
        return;
    };

    if adblock.load(Ordering::Relaxed) {
        if let Some(host) = socks_host(&req) {
            if voe::adblock::is_blocked(host) {
                stream.write_all(&SOCKS_REFUSED).await.ok();
                return;
            }
        }
    }

    let Some(mux) = wait_link(&mut link_rx).await else {
        stream.write_all(&SOCKS_FAIL).await.ok();
        return;
    };
    let Some((sid, rx)) = open_stream(&mux, &req).await else {
        stream.write_all(&SOCKS_FAIL).await.ok();
        return;
    };

    let resp = [0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    if stream.write_all(&resp).await.is_err() {
        mux.deregister(sid);
        return;
    }
    pump(mux, sid, rx, stream).await;
}

async fn accept_loop(listener: TcpListener, link_rx: watch::Receiver<Link>, adblock: Arc<AtomicBool>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(handle_socks(stream, link_rx.clone(), Arc::clone(&adblock)));
            }
            Err(_) => sleep(Duration::from_millis(50)).await,
        }
    }
}

fn socks_connect(host: Option<&str>, dst: SocketAddr) -> Vec<u8> {
    let mut r = vec![0x05, 0x01, 0x00];
    match (host, dst.ip()) {
        (Some(h), _) => {
            r.push(0x03);
            r.push(h.len() as u8);
            r.extend(h.as_bytes());
        }
        (None, IpAddr::V4(ip)) => {
            r.push(0x01);
            r.extend(ip.octets());
        }
        (None, IpAddr::V6(ip)) => {
            r.push(0x04);
            r.extend(ip.octets());
        }
    }
    r.extend(dst.port().to_be_bytes());
    r
}

struct FakeDns {
    by_ip: HashMap<Ipv4Addr, String>,
    by_name: HashMap<String, Ipv4Addr>,
    next: u32,
}

impl FakeDns {
    fn new() -> Self {
        Self { by_ip: HashMap::new(), by_name: HashMap::new(), next: 0 }
    }

    fn ip_for(&mut self, name: &str) -> Ipv4Addr {
        if let Some(ip) = self.by_name.get(name) {
            return *ip;
        }
        let ip = Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 0, 2)) + self.next);
        self.next = (self.next + 1) % 130_000; // recycles the oldest entries
        if let Some(old) = self.by_ip.insert(ip, name.to_string()) {
            self.by_name.remove(&old);
        }
        self.by_name.insert(name.to_string(), ip);
        ip
    }

    fn name_for(&self, ip: Ipv4Addr) -> Option<String> {
        self.by_ip.get(&ip).cloned()
    }
}

async fn handle_dns(mut udp: IpStackUdpStream, dns: Arc<StdMutex<FakeDns>>, adblock: Arc<AtomicBool>) {
    let mut buf = vec![0u8; 2048];
    loop {
        let n = match timeout(Duration::from_secs(10), udp.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return,
        };
        let Ok(q) = DnsMessage::from_vec(&buf[..n]) else { continue };

        let mut resp = DnsMessage::new(q.metadata.id, MessageType::Response, q.metadata.op_code);
        resp.metadata.recursion_desired = true;
        resp.metadata.recursion_available = true;

        if let Some(query) = q.queries.first() {
            resp.add_query(query.clone());
            let name = query.name().to_ascii().trim_end_matches('.').to_lowercase();
            tlog(format!("DNS {:?} {name}", query.query_type()));
            if name == "localhost" || name.ends_with(".localhost") {
                match query.query_type() {
                    RecordType::A => {
                        resp.add_answer(Record::from_rdata(
                            query.name().clone(),
                            30,
                            RData::A(Ipv4Addr::LOCALHOST.into()),
                        ));
                    }
                    RecordType::AAAA => {
                        resp.add_answer(Record::from_rdata(
                            query.name().clone(),
                            30,
                            RData::AAAA(std::net::Ipv6Addr::LOCALHOST.into()),
                        ));
                    }
                    _ => {}
                }
            } else if adblock.load(Ordering::Relaxed) && voe::adblock::is_blocked(&name) {
                resp.metadata.response_code = ResponseCode::NXDomain;
            } else if query.query_type() == RecordType::A {
                let ip = dns.lock().unwrap().ip_for(&name);
                resp.add_answer(Record::from_rdata(query.name().clone(), 30, RData::A(ip.into())));
            }
        }

        if let Ok(bytes) = resp.to_vec() {
            if udp.write_all(&bytes).await.is_err() {
                return;
            }
        }
    }
}

async fn handle_tun_tcp(
    tcp: IpStackTcpStream,
    mut link_rx: watch::Receiver<Link>,
    dns: Arc<StdMutex<FakeDns>>,
    adblock: Arc<AtomicBool>,
) {
    let dst = tcp.peer_addr();
    let host = match dst.ip() {
        IpAddr::V4(ip) => dns.lock().unwrap().name_for(ip),
        _ => None,
    };
    if let Some(h) = &host {
        if adblock.load(Ordering::Relaxed) && voe::adblock::is_blocked(h) {
            return;
        }
    }
    let req = socks_connect(host.as_deref(), dst);
    let t0 = Instant::now();
    tlog(format!("TCP {dst} host={host:?} accepted, opening"));
    let Some(mux) = wait_link(&mut link_rx).await else {
        tlog(format!("TCP {dst} no link after {:?}", t0.elapsed()));
        return;
    };
    let Some((sid, rx)) = open_stream(&mux, &req).await else {
        tlog(format!("TCP {dst} open FAILED after {:?}", t0.elapsed()));
        return;
    };
    tlog(format!("TCP {dst} OPEN_OK after {:?}", t0.elapsed()));
    pump(mux, sid, rx, tcp).await;
}

#[cfg(target_os = "windows")]
pub fn is_admin() -> bool {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = ptr::null_mut();

        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;

        let result = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size,
            &mut size,
        );

        CloseHandle(token);

        result != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(unix)]
fn is_admin() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(target_os = "windows")]
fn launch_elevated(exe: &str, dir: &str, arg: &str) -> bool {
    use std::ptr;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
    let (verb, file, dir, arg) = (wide("runas"), wide(exe), wide(dir), wide(arg));

    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            arg.as_ptr(),
            dir.as_ptr(),
            SW_SHOWNORMAL,
        )
    };
    result as usize > 32
}

#[cfg(target_os = "linux")]
fn launch_elevated(exe: &str, dir: &str, arg: &str) -> bool {
    let mut args = vec!["env".to_string()];
    for key in ["DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"] {
        if let Ok(v) = std::env::var(key) {
            args.push(format!("{key}={v}"));
        }
    }
    args.extend(
        ["sh", "-c", r#"cd "$1" && { "$0" $2 >/dev/null 2>&1 & }"#, exe, dir, arg].map(String::from),
    );
    Command::new("pkexec").args(args).status().is_ok_and(|s| s.success())
}

#[cfg(target_os = "macos")]
fn launch_elevated(exe: &str, dir: &str, arg: &str) -> bool {
    let q = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let shell = format!("cd {} && {{ {} {arg} >/dev/null 2>&1 & }}", q(dir), q(exe));
    let shell = shell.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{shell}\" with administrator privileges");
    Command::new("osascript").args(["-e", &script]).status().is_ok_and(|s| s.success())
}

fn restart_as_admin(ui: &AppWindow, repair: bool) {
    let saved = save_config(&ui_to_config(ui));
    if let (Err(e), false) = (saved, repair) {
        ui.set_tun_mode(false);
        ui.set_server_message(e.into());
        return;
    }
    ui.set_server_message("Relaunching...".into());
    let weak = ui.as_weak();

    std::thread::spawn(move || {
        let ok = match (std::env::current_exe(), std::env::current_dir()) {
            (Ok(exe), Ok(dir)) => {
                let arg = if repair { FIX_FLAG } else { "" };
                launch_elevated(&exe.to_string_lossy(), &dir.to_string_lossy(), arg)
            }
            _ => false,
        };
        let _ = weak.upgrade_in_event_loop(move |ui| {
            if ok {
                let _ = slint::quit_event_loop();
            } else if repair {
                ui.set_server_message("Need admin.".into());
            } else {
                ui.set_tun_mode(false);
                let _ = save_config(&ui_to_config(&ui));
                ui.set_server_message("No admin, turned off VPN mode".into());
            }
        });
    });
}

#[cfg(target_os = "windows")]
mod windows_dns {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid, CreateUnicastIpAddressEntry,
        InitializeUnicastIpAddressEntry, SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS,
        DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET6};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
        RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_MULTI_SZ,
        REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
        SERVICE_CONTROL_PARAMCHANGE, SERVICE_PAUSE_CONTINUE, SERVICE_STATUS,
    };

    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }

    const RULES: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    const RULE_KEY: &str = "{7b0e3c52-9d1a-4c8e-9f3b-766f65000001}";
    const TAG: &str = "voe";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn check(code: u32, what: &str) -> Result<(), String> {
        if code == 0 {
            Ok(())
        } else {
            Err(format!("{what} failed (Windows error {code})"))
        }
    }

    fn create_key(parent: HKEY, path: &str, options: u32) -> Result<HKEY, String> {
        let mut key: HKEY = ptr::null_mut();
        let code = unsafe {
            RegCreateKeyExW(
                parent,
                wide(path).as_ptr(),
                0,
                ptr::null(),
                options,
                KEY_WRITE,
                ptr::null(),
                &mut key,
                ptr::null_mut(),
            )
        };
        check(code, "Creating the DNS rule key")?;
        Ok(key)
    }

    fn set_value(key: HKEY, name: &str, kind: u32, data: &[u8]) -> Result<(), String> {
        let code = unsafe {
            RegSetValueExW(key, wide(name).as_ptr(), 0, kind, data.as_ptr(), data.len() as u32)
        };
        check(code, "Writing the DNS rule")
    }

    fn utf16_bytes(units: &[u16]) -> Vec<u8> {
        units.iter().flat_map(|u| u.to_le_bytes()).collect()
    }

    pub fn reload() {
        unsafe {
            let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
            if !manager.is_null() {
                let service = OpenServiceW(manager, wide("Dnscache").as_ptr(), SERVICE_PAUSE_CONTINUE);
                if !service.is_null() {
                    let mut status: SERVICE_STATUS = std::mem::zeroed();
                    ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &mut status);
                    CloseServiceHandle(service);
                }
                CloseServiceHandle(manager);
            }
            DnsFlushResolverCache();
        }
    }

    pub fn add_rule(server: Ipv4Addr) -> Result<(), String> {
        let parent = create_key(HKEY_LOCAL_MACHINE, RULES, REG_OPTION_NON_VOLATILE)?;
        let rule = create_key(parent, RULE_KEY, REG_OPTION_VOLATILE);
        unsafe { RegCloseKey(parent) };
        let rule = rule?;

        let mut namespaces = wide(".");
        namespaces.push(0);
        let result = set_value(rule, "Version", REG_DWORD, &2u32.to_le_bytes())
            .and_then(|_| set_value(rule, "Name", REG_MULTI_SZ, &utf16_bytes(&namespaces)))
            .and_then(|_| {
                set_value(rule, "GenericDNSServers", REG_SZ, &utf16_bytes(&wide(&server.to_string())))
            })
            .and_then(|_| set_value(rule, "ConfigOptions", REG_DWORD, &8u32.to_le_bytes()))
            .and_then(|_| set_value(rule, "Comment", REG_SZ, &utf16_bytes(&wide(TAG))));
        unsafe { RegCloseKey(rule) };
        reload();
        result
    }

    pub fn remove_rules() {
        let mut parent: HKEY = ptr::null_mut();
        let path = wide(RULES);
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut parent) } != 0 {
            return;
        }

        let mut ours: Vec<Vec<u16>> = Vec::new();
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let code = unsafe {
                RegEnumKeyExW(
                    parent,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if code != 0 {
                break;
            }

            let mut comment = [0u16; 16];
            let mut size = std::mem::size_of_val(&comment) as u32;
            let code = unsafe {
                RegGetValueW(
                    parent,
                    name.as_ptr(),
                    wide("Comment").as_ptr(),
                    RRF_RT_REG_SZ,
                    ptr::null_mut(),
                    comment.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            if code == 0 && comment.starts_with(&wide(TAG)) {
                ours.push(name[..=len as usize].to_vec());
            }
        }

        for name in &ours {
            unsafe { RegDeleteKeyW(parent, name.as_ptr()) };
        }
        unsafe { RegCloseKey(parent) };
        if !ours.is_empty() {
            reload();
        }
    }

    pub fn setup_adapter(index: u32, address: Ipv6Addr, dns: Ipv4Addr) -> Result<(), String> {
        unsafe {
            let mut luid = std::mem::zeroed();
            check(ConvertInterfaceIndexToLuid(index, &mut luid), "Finding the TUN adapter")?;

            let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
            InitializeUnicastIpAddressEntry(&mut row);
            row.InterfaceLuid = luid;
            row.Address.Ipv6.sin6_family = AF_INET6;
            row.Address.Ipv6.sin6_addr.u.Byte = address.octets();
            row.OnLinkPrefixLength = 64;
            row.DadState = IpDadStatePreferred;
            let v6 = check(CreateUnicastIpAddressEntry(&row), "Adding the IPv6 address");

            let mut guid = std::mem::zeroed();
            check(ConvertInterfaceLuidToGuid(&luid, &mut guid), "Finding the TUN adapter")?;
            let mut server = wide(&dns.to_string());
            let mut settings: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
            settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
            settings.Flags = DNS_SETTING_NAMESERVER as u64;
            settings.NameServer = server.as_mut_ptr();
            check(SetInterfaceDnsSettings(guid, &settings), "Setting the adapter DNS")?;
            v6
        }
    }
}

#[cfg(target_os = "windows")]
fn set_dns(tun_index: u32) -> Result<(), String> {
    let address = Ipv6Addr::new(0xfd00, 0x766f, 0x65, 0, 0, 0, 0, 1);
    if let Err(e) = windows_dns::setup_adapter(tun_index, address, TUN_PEER) {
        tlog(e);
    }
    windows_dns::add_rule(TUN_PEER)
}

#[cfg(target_os = "windows")]
fn remove_dns(_tun_index: u32) {
    windows_dns::remove_rules();
}

#[cfg(target_os = "windows")]
fn remove_leftover_dns() {
    windows_dns::remove_rules();
}

#[cfg(target_os = "linux")]
fn resolved_call<B>(method: &str, body: &B) -> zbus::Result<()>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let bus = zbus::blocking::Connection::system()?;
    bus.call_method(
        Some("org.freedesktop.resolve1"),
        "/org/freedesktop/resolve1",
        Some("org.freedesktop.resolve1.Manager"),
        method,
        body,
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_dns(tun_index: u32) -> Result<(), String> {
    let index = tun_index as i32;
    let servers = vec![(2i32, TUN_PEER.octets().to_vec())];
    let result = resolved_call("SetLinkDNS", &(index, servers))
        .and_then(|_| resolved_call("SetLinkDomains", &(index, vec![(".", true)])));
    if let Err(e) = result {
        tlog(format!("systemd-resolved not configured: {e}"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_dns(tun_index: u32) {
    let _ = resolved_call("RevertLink", &(tun_index as i32,));
}

#[cfg(target_os = "macos")]
fn set_dns(_tun_index: u32) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn remove_dns(_tun_index: u32) {}

#[cfg(not(target_os = "windows"))]
fn remove_leftover_dns() {}
struct RouteGuard {
    handle: net_route::Handle,
    added: Vec<net_route::Route>,
    tun_index: u32,
}

impl RouteGuard {
    async fn install(
        server: Ipv4Addr,
        gateway: net_route::Route,
        tun_index: u32,
    ) -> Result<Self, String> {
        let handle = net_route::Handle::new().map_err(|e| format!("Route setup failed: {e}"))?;
        let mut guard = RouteGuard { handle, added: Vec::new(), tun_index };
        match guard.add_all(server, gateway).await {
            Ok(()) => Ok(guard),
            Err(e) => {
                guard.remove().await;
                Err(e)
            }
        }
    }

    async fn add_all(&mut self, server: Ipv4Addr, gateway: net_route::Route) -> Result<(), String> {
        if !server.is_loopback() {
            let mut route = net_route::Route::new(server.into(), 32);
            route.gateway = gateway.gateway;
            route.ifindex = gateway.ifindex;
            #[cfg(target_os = "windows")]
            {
                route.metric = Some(0);
            }
            let _ = self.handle.delete(&route).await;
            self.add(route, true).await?;
        }

        for first_byte in [0u8, 128] {
            let route = net_route::Route::new(Ipv4Addr::new(first_byte, 0, 0, 0).into(), 1)
                .with_gateway(TUN_PEER.into())
                .with_ifindex(self.tun_index);
            #[cfg(target_os = "windows")]
            let route = route.with_metric(0);
            self.add(route, true).await?;
        }

        let tun_index = self.tun_index;
        tokio::task::spawn_blocking(move || set_dns(tun_index))
            .await
            .map_err(|e| format!("DNS setup crashed: {e}"))??;

        #[cfg(not(target_os = "macos"))]
        for first in [0u16, 0x8000] {
            let prefix = Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0);
            let route = net_route::Route::new(prefix.into(), 1).with_ifindex(self.tun_index);
            #[cfg(target_os = "windows")]
            let route = route.with_metric(0);
            self.add(route, false).await?;
        }
        Ok(())
    }

    async fn add(&mut self, route: net_route::Route, critical: bool) -> Result<(), String> {
        let name = format!("{}/{}", route.destination, route.prefix);
        match self.handle.add(&route).await {
            Ok(()) => {
                tlog(format!("route {name} added"));
                self.added.push(route);
            }
            Err(e) if critical => return Err(format!("Route setup failed for {name}: {e}")),
            Err(e) => tlog(format!("route {name} skipped: {e}")),
        }
        Ok(())
    }

    async fn remove(self) {
        trace("route cleanup starting");
        let tun_index = self.tun_index;
        let _ = tokio::task::spawn_blocking(move || remove_dns(tun_index)).await;
        for route in &self.added {
            if let Err(e) = self.handle.delete(route).await {
                tlog(format!("route {}/{} not removed: {e}", route.destination, route.prefix));
            }
        }
    }
}

async fn repair_network() {
    let _ = tokio::task::spawn_blocking(|| {
        remove_leftover_dns();
        #[cfg(target_os = "windows")]
        windows_dns::reload();
    })
    .await;

    let Ok(handle) = net_route::Handle::new() else { return };
    let Ok(routes) = handle.list().await else { return };
    for route in routes.iter().filter(|r| r.prefix == 1 && r.gateway == Some(TUN_PEER.into())) {
        let _ = handle.delete(route).await;
    }
}

async fn internet_works() -> bool {
    let connect = TcpStream::connect(("www.msftconnecttest.com", 80));
    matches!(timeout(Duration::from_secs(8), connect).await, Ok(Ok(_)))
}

#[cfg(target_os = "windows")]
static WINTUN_DLL: &[u8] = include_bytes!("../../wintun/bin/amd64/wintun.dll");

#[cfg(target_os = "windows")]
fn ensure_wintun() -> Result<(), String> {
    let dir = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .parent()
        .ok_or("Can't find the exe folder")?
        .to_path_buf();
    let path = dir.join("wintun.dll");

    if fs::read(&path).map(|b| b == WINTUN_DLL).unwrap_or(false) {
        return Ok(());
    }
    fs::write(&path, WINTUN_DLL).map_err(|e| format!("Can't write wintun.dll: {e}"))
}

#[cfg(not(target_os = "windows"))]
fn ensure_wintun() -> Result<(), String> {
    Ok(())
}

async fn link_gone(link_rx: &mut watch::Receiver<Link>, mux: &Arc<MuxClient>) {
    loop {
        let current = link_rx.borrow().as_ref().is_some_and(|m| Arc::ptr_eq(m, mux));
        if !current || link_rx.changed().await.is_err() {
            return;
        }
    }
}

async fn run_tun(
    mut link_rx: watch::Receiver<Link>,
    adblock: Arc<AtomicBool>,
    mut stop_rx: watch::Receiver<bool>,
    net_lock: Arc<AsyncMutex<()>>,
    rep: Reporter,
) -> Result<(), String> {
    ensure_wintun()?;
    tlog("wintun.dll ready");

    let dns = Arc::new(StdMutex::new(FakeDns::new()));
    let mut was_up = false;
    let mut failed = false;

    loop {
        let linked = tokio::select! {
            _ = wait_stop(&mut stop_rx) => return Ok(()),
            ok = async { link_rx.wait_for(|l| l.is_some()).await.is_ok() } => ok,
        };
        if !linked {
            return Ok(());
        }

        let net = net_lock.lock().await;
        let current = link_rx.borrow().clone();
        let Some(mux) = current else { continue };

        let result = tun_session(&mux, &mut link_rx, &adblock, &mut stop_rx, &dns, || {
            was_up = true;
            if std::mem::take(&mut failed) {
                rep.message("");
            }
            rep.status("Connected", true);
        })
        .await;
        drop(net);

        if let Err(e) = result {
            if !was_up {
                return Err(e);
            }
            failed = true;
            rep.status("VPN setup failed, retrying...", false);
            rep.message(e);
            tokio::select! {
                _ = wait_stop(&mut stop_rx) => return Ok(()),
                _ = sleep(Duration::from_secs(3)) => {}
            }
        }
    }
}

async fn tun_session(
    mux: &Arc<MuxClient>,
    link_rx: &mut watch::Receiver<Link>,
    adblock: &Arc<AtomicBool>,
    stop_rx: &mut watch::Receiver<bool>,
    dns: &Arc<StdMutex<FakeDns>>,
    on_up: impl FnOnce(),
) -> Result<(), String> {
    let server_ip = match &mux.server {
        Some((_, SocketAddr::V4(a))) => *a.ip(),
        _ => return Err("VPN mode needs an IPv4 server address.".to_string()),
    };

    let gateway = net_route::Handle::new()
        .map_err(|e| format!("Can't read the routing table: {e}"))?
        .default_route()
        .await
        .ok()
        .flatten()
        .ok_or("Can't find the default gateway.")?;
    tlog(format!("default gateway {:?} ready", gateway.gateway));

    let current = link_rx.borrow().as_ref().is_some_and(|m| Arc::ptr_eq(m, mux));
    if !current || *stop_rx.borrow() {
        return Ok(());
    }

    let mut cfg = tun::Configuration::default();
    cfg.address(TUN_ADDR).netmask((255, 255, 255, 0)).destination(TUN_PEER).mtu(TUN_MTU).up();
    #[cfg(not(target_os = "macos"))]
    cfg.tun_name(TUN_NAME);

    let dev = tun::create_as_async(&cfg)
        .map_err(|e| format!("Can't create TUN device ({e}). Run as administrator/root."))?;

    let tun_index = dev.tun_index().map_err(|e| format!("Can't find the TUN interface: {e}"))? as u32;
    tlog("TUN device created");

    let mut ipcfg = IpStackConfig::default();
    ipcfg.mtu(TUN_MTU);
    let mut stack = IpStack::new(ipcfg, dev);

    let guard = RouteGuard::install(server_ip, gateway, tun_index).await?;
    tlog("routes + DNS installed, tunnel live");

    if link_rx.borrow().is_some() {
        on_up();
    }

    let result = loop {
        let s = tokio::select! {
            _ = wait_stop(stop_rx) => {
                trace("TUN loop got stop");
                break Ok(());
            }
            _ = link_gone(link_rx, mux) => {
                tlog("link down, turning the VPN off");
                break Ok(());
            }
            s = stack.accept() => match s {
                Ok(s) => s,
                Err(e) => break Err(format!("TUN error: {e}")),
            },
        };
        match s {
            IpStackStream::Tcp(tcp) => {
                tokio::spawn(handle_tun_tcp(tcp, link_rx.clone(), Arc::clone(dns), Arc::clone(adblock)));
            }
            IpStackStream::Udp(udp) if udp.peer_addr().port() == 53 => {
                tokio::spawn(handle_dns(udp, Arc::clone(dns), Arc::clone(adblock)));
            }
            _ => {} // other UDP / ICMP are dropped for now
        }
    };

    guard.remove().await;
    drop(stack);
    tlog("VPN off");
    result
}

async fn run_proxy(config: ClientConfig, stop_rx: watch::Receiver<bool>, rep: Reporter, adblock: Arc<AtomicBool>) {
    let socks_on = !config.local_listen_addr.trim().is_empty();
    let (link_tx, link_rx) = watch::channel::<Link>(None);

    let listener = if socks_on {
        match TcpListener::bind(&config.local_listen_addr).await {
            Ok(l) => Some(l),
            Err(e) => {
                rep.message(format!("Can't listen on {}: {}", config.local_listen_addr, e));
                rep.finished();
                return;
            }
        }
    } else {
        None
    };

    if config.tun {
        let _ = tokio::task::spawn_blocking(remove_leftover_dns).await;
    }

    let (halt_tx, mut halt_rx) = watch::channel(false);
    let halt_tx = Arc::new(halt_tx);
    let forward_task = {
        let halt = Arc::clone(&halt_tx);
        let mut user_stop = stop_rx.clone();
        tokio::spawn(async move {
            wait_stop(&mut user_stop).await;
            trace("stop signal forwarded");
            halt.send_replace(true);
        })
    };

    let socks_task = listener.map(|l| tokio::spawn(accept_loop(l, link_rx.clone(), Arc::clone(&adblock))));

    let net_lock = Arc::new(AsyncMutex::new(()));
    let tun_task = if config.tun {
        let (halt, rep2, rep3) = (Arc::clone(&halt_tx), rep.clone(), rep.clone());
        let (lr, ab, stop2) = (link_rx.clone(), Arc::clone(&adblock), halt_rx.clone());
        let lock = Arc::clone(&net_lock);
        Some(tokio::spawn(async move {
            if let Err(e) = run_tun(lr, ab, stop2, lock, rep3).await {
                halt.send_replace(true);
                rep2.message(e);
            }
        }))
    } else {
        None
    };

    supervise(&config, &link_tx, &mut halt_rx, &rep, &net_lock).await;

    halt_tx.send_replace(true);
    forward_task.abort();
    if let Some(t) = socks_task {
        t.abort();
        let _ = t.await;
    }
    trace("SOCKS listener stopped");
    if let Some(t) = tun_task {
        let _ = t.await;
    }
    trace("TUN task finished");
    rep.finished();
}

type ProxyTask = Arc<StdMutex<Option<JoinHandle<()>>>>;

async fn stop_proxy(stop_tx: &watch::Sender<bool>, task: &ProxyTask) {
    stop_tx.send_replace(true);
    let handle = task.lock().unwrap().take();
    if let Some(h) = handle {
        let _ = timeout(TEARDOWN_TIMEOUT, h).await;
    }
}

async fn self_update(rep: &Reporter, stop_tx: &watch::Sender<bool>, task: &ProxyTask) -> Result<(), String> {
    rep.message("Downloading update...".to_string());

    let bytes = reqwest::get(UPDATE_URL)
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("Download failed: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("Download failed: {e}"))?;

    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let tmp_new = current.with_extension("new");
    let tmp_old = current.with_extension("old");

    fs::write(&tmp_new, &bytes).map_err(|e| format!("Write failed: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&tmp_new).map_err(|e| e.to_string())?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&tmp_new, perms).map_err(|e| e.to_string())?;
    }

    let _ = fs::remove_file(&tmp_old);
    fs::rename(&current, &tmp_old).map_err(|e| format!("Rename current failed: {e}"))?;
    if let Err(e) = fs::rename(&tmp_new, &current) {
        let _ = fs::rename(&tmp_old, &current);
        return Err(format!("Rename new failed: {e}"));
    }

    stop_proxy(stop_tx, task).await;

    Command::new(&current)
        .spawn()
        .map_err(|e| format!("Updated, but restart failed: {e}"))?;
    std::process::exit(0);
}

fn ui_to_config(ui: &AppWindow) -> ClientConfig {
    let remote = ui.get_remote_url().to_string();
    ClientConfig {
        server_url: ui.get_server_url().into(),
        local_listen_addr: ui.get_local_addr().into(),
        username: ui.get_username().into(),
        password: ui.get_password().into(),
        secret_key: ui.get_secret_key().into(),
        remote_url_source: if remote.trim().is_empty() { None } else { Some(remote) },
        tun: ui.get_tun_mode(),
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;
    let ui_handle = ui.as_weak();
    let (initial_cfg, first_run) = load_config_safe(CONFIG_PATH);
    ui.set_version(VERSION.into());
    ui.set_server_url(initial_cfg.server_url.clone().into());
    ui.set_remote_url(initial_cfg.remote_url_source.clone().unwrap_or_default().into());
    ui.set_local_addr(initial_cfg.local_listen_addr.clone().into());
    ui.set_username(initial_cfg.username.clone().into());
    ui.set_password(initial_cfg.password.clone().into());
    ui.set_secret_key(initial_cfg.secret_key.clone().into());
    ui.set_tun_mode(initial_cfg.tun);

    if first_run {
        ui.set_server_message(
            "No config found. Fill in the fields above, then click \"Save Config\" and \"Start Proxy\".".into(),
        );
    }

    let (stop_tx, _stop_rx) = watch::channel(false);

    let adblock = Arc::new(AtomicBool::new(true));
    let proxy_task: ProxyTask = Arc::new(StdMutex::new(None));
    ui.on_adblock_toggled({
        let adblock = Arc::clone(&adblock);
        move |v| adblock.store(v, Ordering::Relaxed)
    });

    ui.on_tun_toggled({
        let ui_h = ui_handle.clone();
        move |enabled| {
            if enabled && !is_admin() {
                restart_as_admin(&ui_h.unwrap(), false);
            }
        }
    });

    ui.on_request_start({
        let ui_h = ui_handle.clone();
        let stop_tx = stop_tx.clone();
        let adblock = Arc::clone(&adblock);
        let proxy_task = Arc::clone(&proxy_task);
        move || {
            let ui = ui_h.unwrap();
            let config = ui_to_config(&ui);

            if config.server_url.trim().is_empty() && config.remote_url_source.is_none() {
                ui.set_server_message("Please fill in a Server URL or a Remote URL.".into());
                return;
            }
            if config.local_listen_addr.trim().is_empty() && !config.tun {
                ui.set_server_message(
                    "Enable VPN mode, or fill in a local SOCKS listen address (or both).".into(),
                );
                return;
            }
            if config.username.trim().is_empty() {
                ui.set_server_message("Please fill in the username.".into());
                return;
            }
            if config.secret_key.len() != 32 {
                ui.set_server_message("Secret key must be exactly 32 characters.".into());
                return;
            }

            if config.tun && !is_admin() {
                restart_as_admin(&ui, false);
                return;
            }

            let save_result = save_config(&config);
            ui.set_server_message(save_result.err().unwrap_or_default().into());
            ui.set_show_update(false);
            ui.set_status("Connecting...".into());
            ui.set_is_running(true);
            stop_tx.send_replace(false);
            let stop_rx = stop_tx.subscribe();
            let rep = Reporter { ui: ui_h.clone() };
            let adblock = Arc::clone(&adblock);
            *START_AT.lock().unwrap() = Some(Instant::now());
            tlog("Start clicked");
            let handle = tokio::spawn(run_proxy(config, stop_rx, rep, adblock));
            *proxy_task.lock().unwrap() = Some(handle);
        }
    });

    ui.on_request_stop({
        let ui_h = ui_handle.clone();
        let stop_tx = stop_tx.clone();
        move || {
            let ui = ui_h.unwrap();
            mark_stop("Stop button");
            let _ = stop_tx.send(true);
            ui.set_status("Stopping...".into());
        }
    });

    ui.on_request_repair({
        let ui_h = ui_handle.clone();
        let stop_tx = stop_tx.clone();
        let proxy_task = Arc::clone(&proxy_task);
        move || {
            let ui = ui_h.unwrap();
            if !is_admin() {
                restart_as_admin(&ui, true);
                return;
            }
            ui.set_is_repairing(true);
            ui.set_server_message("Fixing your internet".into());
            mark_stop("repair button");
            let (ui_h, stop_tx, proxy_task) = (ui_h.clone(), stop_tx.clone(), Arc::clone(&proxy_task));
            tokio::spawn(async move {
                stop_proxy(&stop_tx, &proxy_task).await;
                repair_network().await;
                let message = if internet_works().await {
                    "Your internet works."
                } else {
                    "It's not my fault."
                };
                let _ = ui_h.upgrade_in_event_loop(move |ui| {
                    ui.set_server_message(message.into());
                    ui.set_is_repairing(false);
                });
            });
        }
    });

    ui.on_request_save({
        let ui_h = ui_handle.clone();
        move || {
            let ui = ui_h.unwrap();
            let message = match save_config(&ui_to_config(&ui)) {
                Ok(()) => "Config saved.".to_string(),
                Err(e) => e,
            };
            ui.set_server_message(message.into());
        }
    });

    ui.on_request_update({
        let ui_h = ui_handle.clone();
        let stop_tx = stop_tx.clone();
        let proxy_task = Arc::clone(&proxy_task);
        move || {
            let ui = ui_h.unwrap();
            ui.set_show_update(false);
            let rep = Reporter { ui: ui_h.clone() };
            let (stop_tx, proxy_task) = (stop_tx.clone(), Arc::clone(&proxy_task));
            tokio::spawn(async move {
                if let Err(e) = self_update(&rep, &stop_tx, &proxy_task).await {
                    rep.message(e);
                }
            });
        }
    });

    let rt = tokio::runtime::Runtime::new().unwrap();
    let result = rt.block_on(async {
        if std::env::args().any(|a| a == FIX_FLAG) {
            ui.invoke_request_repair();
        }
        ui.run()
    });
    mark_stop("window closed");
    rt.block_on(stop_proxy(&stop_tx, &proxy_task));
    result
}