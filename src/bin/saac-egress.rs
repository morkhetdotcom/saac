use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Request, Response, StatusCode, Uri,
    body::{Bytes, Incoming},
    client::conn::http1 as client,
    header::{self, HeaderName},
    server::conn::http1 as server,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use saac::egress_policy::{
    DNS_BLOCKING_WORKERS, Endpoint, GATEWAY_CONNECTIONS as GATEWAY_CONCURRENT, GatewayConfig,
    Target, address_allowed,
};
use std::{
    collections::BTreeSet,
    convert::Infallible,
    fs,
    future::Future,
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, copy_bidirectional},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

const CONCURRENT: usize = 32;
const CONNECT_STAGGER: Duration = Duration::from_millis(250);
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
type Body = BoxBody<Bytes, hyper::Error>;

#[derive(Clone)]
struct Activity(Arc<Mutex<Instant>>);

impl Activity {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }

    fn wrap<T>(&self, io: T) -> ActiveIo<T> {
        ActiveIo {
            io,
            activity: self.clone(),
        }
    }

    fn touch(&self) {
        *self.0.lock().expect("activity timestamp") = Instant::now();
    }

    async fn until_idle(&self, duration: Duration, operation: impl Future) {
        let elapsed = async {
            loop {
                let deadline = *self.0.lock().expect("activity timestamp") + duration;
                sleep_until(deadline).await;
                if self.0.lock().expect("activity timestamp").elapsed() >= duration {
                    break;
                }
            }
        };
        tokio::select! {
            _ = operation => {},
            _ = elapsed => {},
        }
    }
}

struct ActiveIo<T> {
    io: T,
    activity: Activity,
}

impl<T: AsyncRead + Unpin> AsyncRead for ActiveIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.touch();
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActiveIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, bytes);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.touch();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn main() -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(DNS_BLOCKING_WORKERS)
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    match args.as_slice() {
        [_, mode, path] if mode == "gateway" => gateway(Path::new(path)).await,
        [_, mode, socket] if mode == "forward" => forward(PathBuf::from(socket)).await,
        [_, mode] if mode == "probe" => timeout(Duration::from_secs(1), probe()).await?,
        _ => anyhow::bail!("usage: saac-egress gateway CONFIG | forward SOCKET"),
    }
}

const HEALTH_REPLY: &[u8; 4] = b"SAAC";

async fn probe() -> Result<()> {
    let mut stream = TcpStream::connect("127.0.0.1:3129").await?;
    let mut reply = [0; HEALTH_REPLY.len()];
    stream.read_exact(&mut reply).await?;
    ensure!(
        &reply == HEALTH_REPLY,
        "egress health endpoint did not reply"
    );
    Ok(())
}

async fn serve_gateway_health(listener: UnixListener) -> Result<()> {
    loop {
        let (mut stream, _) =
            accept_with_retry(|| listener.accept(), Duration::from_millis(100)).await?;
        let _ = timeout(Duration::from_millis(250), stream.write_all(HEALTH_REPLY)).await;
    }
}

async fn forward_health(
    listener: TcpListener,
    socket: PathBuf,
    data_socket: PathBuf,
) -> Result<()> {
    loop {
        let (mut stream, _) =
            accept_with_retry(|| listener.accept(), Duration::from_millis(100)).await?;
        let _ = timeout(Duration::from_millis(250), async {
            let mut upstream = UnixStream::connect(&socket).await?;
            let mut reply = [0; HEALTH_REPLY.len()];
            upstream.read_exact(&mut reply).await?;
            if &reply == HEALTH_REPLY {
                use std::os::unix::fs::FileTypeExt;
                if fs::symlink_metadata(&data_socket)?.file_type().is_socket() {
                    stream.write_all(&reply).await?;
                }
            }
            Ok::<(), io::Error>(())
        })
        .await;
    }
}

struct GatewayLog {
    queue: mpsc::SyncSender<serde_json::Value>,
    dropped: Arc<AtomicU64>,
}

static GATEWAY_LOG: OnceLock<GatewayLog> = OnceLock::new();

impl GatewayLog {
    fn enqueue(&self, event: serde_json::Value) {
        if self.queue.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn log_event(event: serde_json::Value) {
    if let Some(log) = GATEWAY_LOG.get() {
        log.enqueue(event);
    }
}

fn start_gateway_log() -> Result<()> {
    let (queue, events) = mpsc::sync_channel(1024);
    let dropped = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&dropped);
    std::thread::Builder::new()
        .name("gateway-log".into())
        .spawn(move || {
            if let Err(error) = write_gateway_logs(io::stdout().lock(), events, &counter) {
                use std::io::Write;
                let _ = writeln!(
                    io::stderr().lock(),
                    "gateway decision logging unavailable: {error}"
                );
            }
        })?;
    let _ = GATEWAY_LOG.set(GatewayLog { queue, dropped });
    Ok(())
}

fn write_gateway_logs(
    mut output: impl io::Write,
    events: mpsc::Receiver<serde_json::Value>,
    dropped: &AtomicU64,
) -> io::Result<()> {
    for event in events {
        let lost = dropped.swap(0, Ordering::Relaxed);
        if lost != 0 {
            writeln!(
                output,
                "{}",
                serde_json::json!({"dropped_gateway_logs": lost})
            )?;
        }
        writeln!(output, "{event}")?;
        output.flush()?;
    }
    Ok(())
}

struct GatewayBudget {
    reserved: usize,
    shared: Arc<Semaphore>,
}

impl GatewayBudget {
    fn new(total: usize, agents: usize, per_agent: usize) -> Result<Self> {
        ensure!(
            agents > 0 && agents <= total,
            "gateway budget requires at least one slot per agent"
        );
        let reserved = (total / agents / 2).max(1).min(per_agent);
        Ok(Self {
            reserved,
            shared: Arc::new(Semaphore::new(total - agents * reserved)),
        })
    }

    fn agent(&self, limit: usize) -> ConnectionLimits {
        ConnectionLimits {
            agent: Arc::new(Semaphore::new(limit)),
            reserved: Arc::new(Semaphore::new(self.reserved)),
            gateway: Arc::clone(&self.shared),
        }
    }
}

type ResolvedEndpoint = (String, Endpoint, Arc<BTreeSet<Target>>);

fn resolve_endpoints(
    endpoints: std::collections::BTreeMap<String, Endpoint>,
    target_sets: Vec<BTreeSet<Target>>,
) -> Result<Vec<ResolvedEndpoint>> {
    let sets: Vec<_> = target_sets.into_iter().map(Arc::new).collect();
    endpoints
        .into_iter()
        .map(|(agent, mut endpoint)| {
            let allow = match endpoint.target_set {
                Some(index) => {
                    ensure!(endpoint.allow.is_empty(), "endpoint has two allowlists");
                    Arc::clone(sets.get(index).context("unknown gateway target set")?)
                }
                None => Arc::new(std::mem::take(&mut endpoint.allow)),
            };
            Ok((agent, endpoint, allow))
        })
        .collect()
}

async fn gateway(path: &Path) -> Result<()> {
    start_gateway_log()?;
    use std::io::Read;
    let maximum = saac::egress_policy::MAX_GATEWAY_CONFIG;
    let file = fs::File::open(path)?;
    ensure!(
        file.metadata()?.len() <= maximum,
        "gateway configuration exceeds 8 MiB"
    );
    let mut bytes = Vec::new();
    file.take(maximum + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= maximum,
        "gateway configuration exceeds 8 MiB"
    );
    let mut config: GatewayConfig = serde_json::from_slice(&bytes)?;
    drop(bytes);
    config
        .blocked_addresses
        .extend(saac::egress_policy::infrastructure_addresses()?);
    let blocked = Arc::new(config.blocked_addresses);
    let agents = config.endpoints.len();
    let tcp_budget = GatewayBudget::new(GATEWAY_CONCURRENT, agents, CONCURRENT)?;
    let dns_limit = usize::from(config.dns.max_concurrent_per_agent.get());
    ensure!(
        usize::from(config.dns.max_concurrent_total.get()) <= DNS_BLOCKING_WORKERS,
        "DNS total budget exceeds the blocking worker limit"
    );
    let endpoints = resolve_endpoints(config.endpoints, config.target_sets)?;
    let dns_agents = endpoints
        .iter()
        .filter(|(_, _, allow)| allow.iter().any(Target::needs_dns))
        .count();
    let dns_budget = (dns_agents != 0)
        .then(|| {
            GatewayBudget::new(
                usize::from(config.dns.max_concurrent_total.get()),
                dns_agents,
                dns_limit,
            )
        })
        .transpose()?;
    let no_dns = GatewayBudget {
        reserved: 0,
        shared: Arc::new(Semaphore::new(0)),
    };
    let mut listeners = Vec::new();
    for (agent, endpoint, allow) in endpoints {
        let listener = UnixListener::bind(&endpoint.socket)
            .with_context(|| format!("binding proxy socket for {agent}"))?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&endpoint.socket, fs::Permissions::from_mode(0o660))?;
        let health_path = endpoint.socket.with_extension("health");
        let health = UnixListener::bind(&health_path)
            .with_context(|| format!("binding health socket for {agent}"))?;
        fs::set_permissions(&health_path, fs::Permissions::from_mode(0o660))?;
        let dns = if allow.iter().any(Target::needs_dns) {
            dns_budget
                .as_ref()
                .context("missing DNS budget")?
                .agent(dns_limit)
        } else {
            no_dns.agent(0)
        };
        listeners.push((
            listener,
            health,
            Arc::new(Policy {
                name: agent,
                endpoint,
                allow,
                blocked: Arc::clone(&blocked),
                dns,
                connections: tcp_budget.agent(CONCURRENT),
            }),
        ));
    }
    let mut tasks = JoinSet::new();
    for (listener, health, policy) in listeners {
        tasks.spawn(async move {
            let result = tokio::select! {
                result = serve(listener, Arc::clone(&policy)) => result,
                result = serve_gateway_health(health) => result,
            };
            if let Err(error) = result {
                log_event(
                    serde_json::json!({"agent": policy.name, "listener_error": error.to_string()}),
                );
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result {
            log_event(serde_json::json!({"listener_task_error": error.to_string()}));
        }
    }
    anyhow::bail!("gateway has no serving listeners")
}

struct ConnectionLimits {
    agent: Arc<Semaphore>,
    reserved: Arc<Semaphore>,
    gateway: Arc<Semaphore>,
}

type ConnectionPermits = Arc<(OwnedSemaphorePermit, OwnedSemaphorePermit)>;

impl ConnectionLimits {
    #[cfg(test)]
    fn new(gateway: Arc<Semaphore>, limit: usize) -> Self {
        Self {
            agent: Arc::new(Semaphore::new(limit)),
            reserved: Arc::new(Semaphore::new(0)),
            gateway,
        }
    }

    fn admit(&self) -> Option<ConnectionPermits> {
        let agent = Arc::clone(&self.agent).try_acquire_owned().ok()?;
        let gateway = Arc::clone(&self.reserved)
            .try_acquire_owned()
            .or_else(|_| Arc::clone(&self.gateway).try_acquire_owned())
            .ok()?;
        Some(Arc::new((agent, gateway)))
    }
}

async fn accept_with_retry<T, F>(mut accept: impl FnMut() -> F, backoff: Duration) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    use rustix::io::Errno;
    loop {
        match accept().await {
            Err(error)
                if matches!(
                    Errno::from_io_error(&error),
                    Some(
                        Errno::INTR
                            | Errno::CONNABORTED
                            | Errno::MFILE
                            | Errno::NFILE
                            | Errno::NOBUFS
                            | Errno::NOMEM
                    )
                ) =>
            {
                log_event(serde_json::json!({"accept_retry": error.to_string()}));
                tokio::time::sleep(backoff).await;
            }
            result => return result,
        }
    }
}

async fn serve(listener: UnixListener, policy: Arc<Policy>) -> Result<()> {
    loop {
        let (stream, _) =
            accept_with_retry(|| listener.accept(), Duration::from_millis(100)).await?;
        let Some(permits) = policy.connections.admit() else {
            log_event(serde_json::json!({"event": "tcp_admission_rejected", "agent": policy.name}));
            continue;
        };
        let policy = Arc::clone(&policy);
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let policy = Arc::clone(&policy);
                let permits = Arc::clone(&permits);
                async move { Ok::<_, Infallible>(policy.handle(request, permits).await) }
            });
            let mut builder = server::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(OPEN_TIMEOUT)
                .max_buf_size(32 * 1024);
            let activity = Activity::new();
            activity
                .until_idle(
                    IDLE_TIMEOUT,
                    builder
                        .serve_connection(TokioIo::new(activity.wrap(stream)), service)
                        .with_upgrades(),
                )
                .await;
        });
    }
}

struct Policy {
    name: String,
    endpoint: Endpoint,
    allow: Arc<BTreeSet<Target>>,
    blocked: Arc<BTreeSet<IpAddr>>,
    connections: ConnectionLimits,
    dns: ConnectionLimits,
}

impl Policy {
    fn allowed_addresses(&self, addresses: Vec<SocketAddr>, port: u16) -> BTreeSet<SocketAddr> {
        addresses
            .into_iter()
            .filter(|address| address_allowed(address.ip(), port, &self.allow, &self.blocked))
            .collect()
    }

    fn log(&self, decision: &str, target: &Target, reason: &str) {
        log_event(serde_json::json!({
            "agent": self.name, "host": target.host, "port": target.port,
            "decision": decision, "reason": reason,
        }));
    }

    async fn handle(
        &self,
        mut request: Request<Incoming>,
        permits: ConnectionPermits,
    ) -> Response<Body> {
        let tunnel = request.method() == hyper::Method::CONNECT;
        let target = match destination(request.uri(), tunnel) {
            Ok(target) => target,
            Err(_) => return response(StatusCode::BAD_REQUEST, "invalid proxy target"),
        };
        if !tunnel && !self.endpoint.allow_plain_http {
            self.log("deny", &target, "plain_http_disabled");
            return response(StatusCode::FORBIDDEN, "plain HTTP is disabled");
        }
        if !self.allow.contains(&target) {
            self.log("deny", &target, "target_not_listed");
            return response(StatusCode::FORBIDDEN, "destination not allowed");
        }
        let addresses = if let Ok(ip) = target.host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, target.port)]
        } else {
            let Some(permits) = self.dns.admit() else {
                self.log("deny", &target, "dns_budget_exhausted");
                return response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "DNS resolution budget exhausted",
                );
            };
            let fqdn = format!("{}.", target.host);
            let port = target.port;
            let deadline = Instant::now() + OPEN_TIMEOUT;
            let lookup = spawn_dns_until(permits, deadline, move || {
                (fqdn.as_str(), port)
                    .to_socket_addrs()
                    .map(|addresses| addresses.collect())
            });
            match await_dns(lookup, deadline).await {
                Some(Ok(addresses)) => addresses,
                _ => {
                    self.log("error", &target, "resolution_failed");
                    return response(StatusCode::BAD_GATEWAY, "destination resolution failed");
                }
            }
        };
        let allowed = self.allowed_addresses(addresses, target.port);
        if allowed.is_empty() {
            self.log("deny", &target, "address_not_allowed");
            return response(StatusCode::FORBIDDEN, "destination address not allowed");
        }
        // Connect only to the numeric addresses already checked against policy.
        let upstream = match timeout(OPEN_TIMEOUT, connect(allowed)).await {
            Ok(Some(stream)) => stream,
            _ => {
                self.log("error", &target, "connect_failed");
                return response(StatusCode::BAD_GATEWAY, "destination connection failed");
            }
        };
        self.log("allow", &target, if tunnel { "connect" } else { "http" });

        if tunnel {
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let _permits = permits;
                if let Ok(Ok(client)) = timeout(OPEN_TIMEOUT, upgrade).await {
                    let activity = Activity::new();
                    let mut client = activity.wrap(TokioIo::new(client));
                    let mut upstream = activity.wrap(upstream);
                    activity
                        .until_idle(IDLE_TIMEOUT, copy_bidirectional(&mut client, &mut upstream))
                        .await;
                }
            });
            return response(StatusCode::OK, "");
        }
        match forward_http(request, upstream, &target).await {
            Ok(reply) => reply,
            _ => response(StatusCode::BAD_GATEWAY, "destination HTTP request failed"),
        }
    }
}

fn destination(uri: &Uri, tunnel: bool) -> Result<Target> {
    let authority = uri.authority().context("missing proxy authority")?;
    ensure!(!authority.as_str().contains('@'), "invalid proxy authority");
    let host = authority.host();
    let suffix = authority
        .as_str()
        .strip_prefix(host)
        .context("invalid proxy authority")?;
    ensure!(
        if tunnel {
            uri.scheme().is_none() && !suffix.is_empty()
        } else {
            uri.scheme_str() == Some("http")
        },
        "expected HTTP URL or CONNECT host and port"
    );
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let port = if suffix.is_empty() {
        80
    } else {
        let digits = suffix
            .strip_prefix(':')
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
            .context("invalid proxy port")?;
        digits.parse::<u16>().context("invalid proxy port")?
    };
    Target {
        host: unbracketed.to_owned(),
        port,
    }
    .canonical()
}

#[cfg(test)]
fn spawn_dns<T: Send + 'static>(
    permits: ConnectionPermits,
    resolve: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    tokio::task::spawn_blocking(move || {
        let _permits = permits;
        resolve()
    })
}

fn spawn_dns_until<T: Send + 'static>(
    permits: ConnectionPermits,
    deadline: Instant,
    resolve: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<Option<T>> {
    tokio::task::spawn_blocking(move || {
        let _permits = permits;
        (Instant::now() < deadline).then(resolve)
    })
}

async fn await_dns<T>(
    mut lookup: tokio::task::JoinHandle<Option<T>>,
    deadline: Instant,
) -> Option<T> {
    match tokio::time::timeout_at(deadline, &mut lookup).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => None,
        Err(_) => {
            lookup.abort();
            None
        }
    }
}

async fn connect(addresses: BTreeSet<SocketAddr>) -> Option<TcpStream> {
    connect_staggered(
        interleave_address_families(&addresses),
        CONNECT_STAGGER,
        |address| async move {
            timeout(Duration::from_secs(3), TcpStream::connect(address))
                .await
                .ok()?
                .ok()
        },
    )
    .await
}

fn interleave_address_families(addresses: &BTreeSet<SocketAddr>) -> Vec<SocketAddr> {
    let mut ipv4 = addresses.iter().copied().filter(SocketAddr::is_ipv4);
    let mut ipv6 = addresses.iter().copied().filter(SocketAddr::is_ipv6);
    let mut ordered = Vec::with_capacity(addresses.len());
    while ordered.len() < addresses.len() {
        ordered.extend(ipv4.next());
        ordered.extend(ipv6.next());
    }
    ordered
}

async fn connect_staggered<T, F>(
    addresses: impl IntoIterator<Item = SocketAddr>,
    stagger: Duration,
    dial: impl Fn(SocketAddr) -> F,
) -> Option<T>
where
    T: Send + 'static,
    F: Future<Output = Option<T>> + Send + 'static,
{
    let mut addresses = addresses.into_iter().peekable();
    let mut pending = JoinSet::new();
    let mut next = Instant::now();
    loop {
        if pending.is_empty() {
            pending.spawn(dial(addresses.next()?));
            next = Instant::now() + stagger;
        }
        tokio::select! {
            result = pending.join_next() => {
                if let Some(Ok(Some(connection))) = result {
                    return Some(connection);
                }
            }
            _ = sleep_until(next), if pending.len() < 2 && addresses.peek().is_some() => {
                if let Some(address) = addresses.next() {
                    pending.spawn(dial(address));
                    next = Instant::now() + stagger;
                }
            }
        }
    }
}

async fn forward_http(
    mut request: Request<Incoming>,
    upstream: TcpStream,
    target: &Target,
) -> Result<Response<Body>> {
    let authority = if target.host.contains(':') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    *request.uri_mut() = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .parse()?;
    strip_hop_headers(request.headers_mut());
    request
        .headers_mut()
        .insert(header::HOST, authority.parse()?);
    let activity = Activity::new();
    let (mut sender, connection) = timeout(
        OPEN_TIMEOUT,
        client::handshake(TokioIo::new(activity.wrap(upstream))),
    )
    .await??;
    tokio::spawn(async move {
        activity.until_idle(IDLE_TIMEOUT, connection).await;
    });
    let mut reply = sender.send_request(request).await?;
    ensure!(
        reply.status() != StatusCode::SWITCHING_PROTOCOLS,
        "unexpected HTTP upgrade"
    );
    strip_hop_headers(reply.headers_mut());
    Ok(reply.map(BodyExt::boxed))
}

fn strip_hop_headers(headers: &mut hyper::HeaderMap) {
    let dynamic: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|name| HeaderName::from_bytes(name.trim_ascii()).ok())
        .collect();
    for name in dynamic {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn response(status: StatusCode, text: &'static str) -> Response<Body> {
    let body = Full::new(Bytes::from_static(text.as_bytes()))
        .map_err(|never| match never {})
        .boxed();
    let mut reply = Response::new(body);
    *reply.status_mut() = status;
    reply
}

async fn forward(socket: PathBuf) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:3128").await?;
    let health = TcpListener::bind("127.0.0.1:3129").await?;
    let health_path = socket.with_extension("health");
    tokio::select! {
        result = forward_proxy(listener, socket.clone()) => result,
        result = forward_health(health, health_path, socket) => result,
    }
}

async fn forward_proxy(listener: TcpListener, socket: PathBuf) -> Result<()> {
    let connections = Arc::new(Semaphore::new(CONCURRENT));
    loop {
        let (client, _) =
            accept_with_retry(|| listener.accept(), Duration::from_millis(100)).await?;
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            continue;
        };
        let socket = socket.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(Ok(proxy)) = timeout(OPEN_TIMEOUT, UnixStream::connect(socket)).await {
                let activity = Activity::new();
                let mut client = activity.wrap(client);
                let mut proxy = activity.wrap(proxy);
                activity
                    .until_idle(IDLE_TIMEOUT, copy_bidirectional(&mut client, &mut proxy))
                    .await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn loader_retains_private_ip_grants_in_both_formats() -> Result<()> {
        let allowed = Target {
            host: "10.25.0.2".into(),
            port: 8080,
        };
        let blocked = Target {
            host: "10.25.0.3".into(),
            port: 8080,
        };
        let fqdn = Target {
            host: "local.saac.invalid".into(),
            port: 8080,
        };
        let allow = BTreeSet::from([allowed, blocked, fqdn.clone()]);
        for deduplicated in [false, true] {
            let config = GatewayConfig {
                dns: Default::default(),
                blocked_addresses: BTreeSet::from(["10.25.0.3".parse()?]),
                endpoints: BTreeMap::from([(
                    "developer".into(),
                    Endpoint {
                        socket: "/unused.sock".into(),
                        allow: if deduplicated {
                            BTreeSet::new()
                        } else {
                            allow.clone()
                        },
                        target_set: deduplicated.then_some(0),
                        allow_plain_http: true,
                    },
                )]),
                target_sets: if deduplicated {
                    vec![allow.clone()]
                } else {
                    vec![]
                },
            };
            let config: GatewayConfig = serde_json::from_slice(&serde_json::to_vec(&config)?)?;
            let (name, endpoint, allow) = resolve_endpoints(config.endpoints, config.target_sets)?
                .pop()
                .unwrap();
            let policy = Policy {
                name,
                endpoint,
                allow,
                blocked: Arc::new(config.blocked_addresses),
                connections: ConnectionLimits::new(Arc::new(Semaphore::new(1)), 1),
                dns: ConnectionLimits::new(Arc::new(Semaphore::new(1)), 1),
            };
            assert!(policy.allow.contains(&fqdn));
            let addresses = ["10.25.0.2:8080", "10.25.0.3:8080", "10.25.0.4:8080"]
                .into_iter()
                .map(str::parse)
                .collect::<std::result::Result<Vec<_>, _>>()?;
            assert_eq!(
                policy.allowed_addresses(addresses, 8080),
                BTreeSet::from(["10.25.0.2:8080".parse()?])
            );
        }
        Ok(())
    }

    #[test]
    fn idle_agents_keep_tcp_and_dns_reservations_under_asymmetric_load() -> Result<()> {
        for (total, agents, limit) in [(128, 5, 32), (64, 8, 10), (128, 65, 32)] {
            let budget = GatewayBudget::new(total, agents, limit)?;
            let limits: Vec<_> = (0..agents).map(|_| budget.agent(limit)).collect();
            let mut held = Vec::new();
            for agent in &limits[..agents - 1] {
                while let Some(permit) = agent.admit() {
                    held.push(permit);
                }
            }
            let last = &limits[agents - 1];
            while let Some(permit) = last.admit() {
                held.push(permit);
            }
            assert_eq!(last.reserved.available_permits(), 0);
            assert_eq!(held.len(), total);
        }
        Ok(())
    }

    #[tokio::test]
    async fn health_path_responds_with_all_proxy_slots_occupied() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let proxy_path = directory.path().join("proxy.sock");
        let upstream = UnixListener::bind(&proxy_path)?;
        let gateway_health_path = proxy_path.with_extension("health");
        let health = UnixListener::bind(&gateway_health_path)?;
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_address = tcp.local_addr()?;
        let tcp_health = TcpListener::bind("127.0.0.1:0").await?;
        let health_address = tcp_health.local_addr()?;
        let mut tasks = JoinSet::new();
        tasks.spawn(forward_proxy(tcp, proxy_path.clone()));
        tasks.spawn(forward_health(
            tcp_health,
            gateway_health_path,
            proxy_path.clone(),
        ));
        tasks.spawn(serve_gateway_health(health));

        timeout(Duration::from_secs(3), async {
            let mut streams = Vec::new();
            for _ in 0..CONCURRENT {
                let client = TcpStream::connect(proxy_address).await?;
                let (gateway, _) = upstream.accept().await?;
                streams.push((client, gateway));
            }
            let mut probe = TcpStream::connect(health_address).await?;
            let mut reply = [0; HEALTH_REPLY.len()];
            probe.read_exact(&mut reply).await?;
            assert_eq!(&reply, HEALTH_REPLY);
            assert_eq!(streams.len(), CONCURRENT);
            assert!(
                timeout(Duration::from_millis(50), upstream.accept())
                    .await
                    .is_err()
            );
            fs::remove_file(&proxy_path)?;
            let mut probe = TcpStream::connect(health_address).await?;
            assert_eq!(probe.read(&mut reply).await?, 0);
            Ok::<(), io::Error>(())
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn timed_out_dns_keeps_its_budget_until_the_resolver_finishes() {
        let total = Arc::new(Semaphore::new(1));
        let dns = ConnectionLimits::new(Arc::clone(&total), 1);
        let other_agent = ConnectionLimits::new(Arc::clone(&total), 1);
        let (finish, receiver) = std::sync::mpsc::channel();
        let (started, waiting) = tokio::sync::oneshot::channel();
        let deadline = Instant::now() + Duration::from_millis(100);
        let task = spawn_dns_until(dns.admit().unwrap(), deadline, move || {
            started.send(()).unwrap();
            receiver.recv_timeout(Duration::from_secs(2))
        });
        waiting.await.unwrap();
        assert!(await_dns(task, deadline).await.is_none());
        assert!(dns.admit().is_none());
        assert!(other_agent.admit().is_none());
        finish.send(()).unwrap();
        timeout(Duration::from_secs(1), async {
            while other_agent.admit().is_none() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn expired_dns_job_does_not_execute_after_leaving_blocking_queue() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let (finish, wait) = std::sync::mpsc::channel();
            let (started, ready) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(2)).unwrap();
            });
            ready.await.unwrap();
            let dns = ConnectionLimits::new(Arc::new(Semaphore::new(1)), 1);
            let executed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let called = Arc::clone(&executed);
            let deadline = Instant::now() + Duration::from_millis(20);
            let job = spawn_dns_until(dns.admit().unwrap(), deadline, move || {
                called.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            assert!(await_dns(job, deadline).await.is_none());
            finish.send(()).unwrap();
            blocker.await.unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(!executed.load(std::sync::atomic::Ordering::Relaxed));
            assert!(dns.admit().is_some());
        });
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "run the gateway load benchmark explicitly"]
    async fn benchmark_dns_pressure_and_short_http() {
        let budgets = Arc::new(Semaphore::new(64));
        let agents: Vec<_> = (0..8)
            .map(|_| ConnectionLimits::new(Arc::clone(&budgets), 10))
            .collect();
        let started = Instant::now();
        let mut tasks = Vec::new();
        let mut rejected = 0;
        let (finish, hold) = std::sync::mpsc::channel();
        let hold = Arc::new(Mutex::new(hold));
        for i in 0..160 {
            if let Some(permits) = agents[i % agents.len()].admit() {
                let hold = Arc::clone(&hold);
                tasks.push(spawn_dns(permits, move || {
                    let _ = hold.lock().unwrap().recv_timeout(Duration::from_secs(10));
                }));
            } else {
                rejected += 1;
            }
        }
        println!(
            "synthetic_dns_requests=160 admitted={} rejected={rejected} admission_ms={:.3}",
            tasks.len(),
            started.elapsed().as_secs_f64() * 1000.0
        );
        assert_eq!(tasks.len(), 64);
        let recovery = Instant::now();
        for _ in &tasks {
            finish.send(()).unwrap();
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(budgets.available_permits(), 64);
        println!(
            "synthetic_dns_recovery_ms={:.3}",
            recovery.elapsed().as_secs_f64() * 1000.0
        );
        let mut samples = Vec::new();
        for _ in 0..40 {
            let now = Instant::now();
            short_http_fixture().await;
            samples.push(now.elapsed());
        }
        samples.sort_unstable();
        println!(
            "local_http_requests={} median_ms={:.3} p95_ms={:.3}",
            samples.len(),
            samples[samples.len() / 2].as_secs_f64() * 1000.0,
            samples[samples.len() * 95 / 100 - 1].as_secs_f64() * 1000.0
        );
    }

    #[test]
    fn gateway_limits_apply_globally_and_per_agent() {
        let global = Arc::new(Semaphore::new(2));
        let alice = ConnectionLimits::new(Arc::clone(&global), 1);
        let bob = ConnectionLimits::new(Arc::clone(&global), 2);
        let alice_lease = alice.admit().unwrap();
        assert!(alice.admit().is_none());
        let bob_lease = bob.admit().unwrap();
        assert!(bob.admit().is_none());
        let upgraded = Arc::clone(&alice_lease);
        drop(alice_lease);
        assert!(bob.admit().is_none());
        drop(upgraded);
        assert!(bob.admit().is_some());
        drop(bob_lease);
        assert_eq!(global.available_permits(), 2);
    }

    #[tokio::test]
    async fn staggered_dial_uses_second_candidate_when_first_stalls() {
        let first = "192.0.2.1:443".parse().unwrap();
        let second = "192.0.2.2:443".parse().unwrap();
        let third = "192.0.2.3:443".parse().unwrap();
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&attempts);
        let winner = timeout(
            Duration::from_secs(2),
            connect_staggered(
                [first, second, third],
                Duration::from_millis(15),
                move |address| {
                    let observed = Arc::clone(&observed);
                    async move {
                        observed.lock().unwrap().push(address);
                        if address == first {
                            std::future::pending().await
                        } else {
                            Some(address)
                        }
                    }
                },
            ),
        )
        .await
        .unwrap();
        assert_eq!(winner, Some(second));
        assert_eq!(*attempts.lock().unwrap(), [first, second]);
    }

    #[tokio::test]
    async fn ipv6_is_attempted_before_the_ipv4_backlog() {
        let ipv6 = "[2001:db8::1]:443".parse().unwrap();
        let addresses = (1..20)
            .map(|n| format!("192.0.2.{n}:443").parse().unwrap())
            .chain([ipv6])
            .collect();
        let winner = timeout(
            Duration::from_millis(200),
            connect_staggered(
                interleave_address_families(&addresses),
                Duration::from_millis(5),
                move |address| async move {
                    if address == ipv6 {
                        Some(address)
                    } else {
                        std::future::pending().await
                    }
                },
            ),
        )
        .await
        .unwrap();
        assert_eq!(winner, Some(ipv6));
    }

    #[tokio::test]
    async fn transient_accept_error_recovers() {
        let mut outcomes = [
            Err(io::Error::from_raw_os_error(
                rustix::io::Errno::MFILE.raw_os_error(),
            )),
            Ok(7),
        ]
        .into_iter();
        let result = accept_with_retry(
            || std::future::ready(outcomes.next().unwrap()),
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(result.unwrap(), 7);
    }

    #[test]
    fn gateway_logger_surfaces_write_errors() {
        struct BrokenWriter;
        impl io::Write for BrokenWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "broken test sink",
                ))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (send, events) = mpsc::sync_channel(1);
        send.send(serde_json::json!({"decision": "deny"})).unwrap();
        let error = write_gateway_logs(BrokenWriter, events, &AtomicU64::new(0)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn gateway_logging_drops_events_when_the_sink_stalls() {
        let (queue, receiver) = mpsc::sync_channel(1);
        let dropped = Arc::new(AtomicU64::new(0));
        let log = GatewayLog {
            queue,
            dropped: Arc::clone(&dropped),
        };
        log.enqueue(serde_json::json!(1));
        log.enqueue(serde_json::json!(2));
        assert_eq!(receiver.try_recv().unwrap(), serde_json::json!(1));
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn validates_proxy_target_form_and_port() {
        for (uri, tunnel, host, port) in [
            (
                "http://Example.INVALID./path?q=1",
                false,
                "example.invalid",
                80,
            ),
            (
                "http://example.invalid:8080",
                false,
                "example.invalid",
                8080,
            ),
            ("example.invalid:443", true, "example.invalid", 443),
            ("[::ffff:192.168.0.2]:443", true, "192.168.0.2", 443),
        ] {
            let result = destination(&uri.parse().unwrap(), tunnel).unwrap();
            assert_eq!(result.host, host);
            assert_eq!(result.port, port);
        }
        for (uri, tunnel) in [
            ("/origin-form", false),
            ("https://example.invalid/", false),
            ("http://user@example.invalid/", false),
            ("http://example.invalid:0/", false),
            ("http://example.invalid:65536/", false),
            ("http://example.invalid:/", false),
            ("http://example.invalid:+80/", false),
            ("http://example.invalid:443/", true),
            ("example.invalid", true),
        ] {
            assert!(
                uri.parse::<Uri>()
                    .map_or(true, |uri| destination(&uri, tunnel).is_err()),
                "{uri}"
            );
        }
    }

    #[test]
    fn removes_connection_scoped_headers() {
        let mut headers = hyper::HeaderMap::new();
        headers.append(header::CONNECTION, "keep-alive, x-local".parse().unwrap());
        headers.append(header::CONNECTION, "x-extra".parse().unwrap());
        headers.append(
            header::CONNECTION,
            hyper::header::HeaderValue::from_bytes(b"x-valid, \xff").unwrap(),
        );
        for name in [
            "x-local",
            "x-extra",
            "x-valid",
            "upgrade",
            "proxy-authorization",
            "content-type",
        ] {
            headers.insert(HeaderName::from_static(name), "value".parse().unwrap());
        }
        strip_hop_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key(header::CONTENT_TYPE));
    }

    async fn proxy_request(socket: &Path, request: &[u8]) -> String {
        let mut client = UnixStream::connect(socket).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        output
    }

    #[tokio::test]
    async fn activity_can_outlast_idle_period_and_stalls_terminate() {
        let (mut writer, reader) = tokio::io::duplex(64);
        let activity = Activity::new();
        let mut reader = activity.wrap(reader);
        let period = Duration::from_millis(100);
        let driver = tokio::spawn(async move {
            for _ in 0..6 {
                writer.write_all(b"x").await.unwrap();
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let mut received = Vec::new();
        timeout(
            Duration::from_secs(2),
            activity.until_idle(period, reader.read_to_end(&mut received)),
        )
        .await
        .unwrap();
        assert_eq!(received, b"xxxxxx");
        driver.abort();
    }

    #[tokio::test]
    async fn forwards_http_to_a_controlled_upstream_with_normalized_headers() {
        short_http_fixture().await;
    }

    async fn short_http_fixture() {
        timeout(Duration::from_secs(5), async {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_addr = upstream.local_addr().unwrap();
            let upstream_task = tokio::spawn(async move {
                let (stream, _) = upstream.accept().await.unwrap();
                let service = service_fn(|request: Request<Incoming>| async move {
                    assert_eq!(request.uri(), "/health?q=1");
                    assert_eq!(request.headers()[header::HOST], "health.invalid:80");
                    assert!(!request.headers().contains_key("x-hop"));
                    let mut reply = response(StatusCode::OK, "upstream-ok");
                    reply
                        .headers_mut()
                        .insert(header::CONNECTION, "x-local".parse().unwrap());
                    reply
                        .headers_mut()
                        .insert("x-local", "upstream-only".parse().unwrap());
                    Ok::<_, Infallible>(reply)
                });
                server::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .unwrap();
            });

            let (client, server) = tokio::io::duplex(8192);
            let proxy = tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let target = destination(request.uri(), false).unwrap();
                    let stream = TcpStream::connect(upstream_addr).await.unwrap();
                    Ok::<_, Infallible>(forward_http(request, stream, &target).await.unwrap())
                });
                server::Builder::new()
                    .serve_connection(TokioIo::new(server), service)
                    .await
                    .unwrap();
            });
            let (mut sender, driver) = client::handshake(TokioIo::new(client)).await.unwrap();
            let driver = tokio::spawn(driver);
            let request = Request::builder()
                .uri("http://HEALTH.invalid/health?q=1")
                .header(header::HOST, "other.invalid")
                .header(header::CONNECTION, "x-hop")
                .header("x-hop", "client-only")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let response = sender.send_request(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(!response.headers().contains_key("x-local"));
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "upstream-ok"
            );
            driver.abort();
            proxy.abort();
            upstream_task.abort();
        })
        .await
        .expect("local HTTP fixture timed out");
    }

    #[tokio::test]
    async fn enforces_per_socket_policy_and_recovers_after_client_abort() {
        timeout(Duration::from_secs(5), async {
            let dir = tempfile::tempdir().unwrap();
            let blocked = Arc::new(BTreeSet::new());
            let mut servers = JoinSet::new();
            let endpoint_sockets = BTreeMap::from([
                ("developer", BTreeSet::from([Target { host: "127.0.0.1".into(), port: 443 }])),
                ("reviewer", BTreeSet::new()),
            ]);
            for (name, allow) in endpoint_sockets {
                let socket = dir.path().join(name);
                let listener = UnixListener::bind(&socket).unwrap();
                let policy = Arc::new(Policy {
                    name: name.into(),
                    endpoint: Endpoint { socket, allow: Default::default(), target_set: None, allow_plain_http: false },
                    allow: Arc::new(allow),
                    blocked: Arc::clone(&blocked),
                    dns: ConnectionLimits::new(Arc::new(Semaphore::new(64)), 10),
                    connections: ConnectionLimits::new(Arc::new(Semaphore::new(GATEWAY_CONCURRENT)), CONCURRENT),
                });
                servers.spawn(serve(listener, policy));
            }

            let developer = dir.path().join("developer");
            let reviewer = dir.path().join("reviewer");
            let mut aborted = UnixStream::connect(&developer).await.unwrap();
            aborted.write_all(b"GET ").await.unwrap();
            drop(aborted);
            let exact = b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nConnection: close\r\n\r\n";
            assert!(proxy_request(&developer, exact).await.contains("destination address not allowed"));
            assert!(proxy_request(&reviewer, exact).await.contains("destination not allowed"));
            let other_port = b"GET http://127.0.0.1:80/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
            assert!(proxy_request(&developer, other_port).await.contains("plain HTTP is disabled"));
            let malformed = b"GET / HTTP/1.1\r\nHost: test.invalid\r\nConnection: close\r\n\r\n";
            assert!(proxy_request(&developer, malformed).await.starts_with("HTTP/1.1 400"));
        }).await.expect("local egress fixture timed out");
    }
}
