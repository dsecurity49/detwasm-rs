#![deny(clippy::disallowed_types)]
//! Deterministic virtual TCP, UDP, and DNS socket hub (`DetSocketHub`).
//!
//! Replaces OS networking with an in-memory, `BTreeMap`-backed virtual fabric supporting:
//! - Full WASI 0.2/0.3 multi-step TCP/UDP state machines (IPv4 & IPv6 family enforcement).
//! - Configurable per-socket receive buffers (partial-write backpressure), virtual delivery
//!   latency queues with FIFO ordering, and delayed FIN/EOF sequencing.
//! - Symmetric node isolation, directed link partitions, node crash resets (`ECONNRESET`),
//!   deterministic DNS resolution, and bit-exact snapshot/restore + BLAKE3 Merkle hashing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use detwasm_types::{DetRng, DetRngState, NodeId, PageHash, Seed64, SimTimeNs};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
/// Opaque deterministic identifier for a virtual TCP or UDP socket in [`DetSocketHub`].
pub struct SocketId(pub u32);

/// Virtual IPv4 or IPv6 address inside `DetSocketHub`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VirtIp {
    /// IPv4 address octets.
    V4([u8; 4]),
    /// IPv6 address segments.
    V6([u16; 8]),
}

impl VirtIp {
    /// Returns `true` if this address is IPv6.
    pub fn is_v6(self) -> bool {
        matches!(self, VirtIp::V6(_))
    }

    /// Returns `127.0.0.1` or `::1` depending on `is_v6`.
    pub fn loopback(is_v6: bool) -> Self {
        if is_v6 {
            VirtIp::V6([0, 0, 0, 0, 0, 0, 0, 1])
        } else {
            VirtIp::V4([127, 0, 0, 1])
        }
    }

    /// Returns `0.0.0.0` or `::` depending on `is_v6`.
    pub fn unspecified(is_v6: bool) -> Self {
        if is_v6 {
            VirtIp::V6([0; 8])
        } else {
            VirtIp::V4([0; 4])
        }
    }

    /// Returns `true` if this address is `0.0.0.0` or `::`.
    pub fn is_unspecified(self) -> bool {
        match self {
            VirtIp::V4(o) => o == [0, 0, 0, 0],
            VirtIp::V6(s) => s == [0; 8],
        }
    }

    /// Returns `true` if this address is IPv4 `127.x.x.x` or IPv6 `::1`.
    pub fn is_loopback(self) -> bool {
        match self {
            VirtIp::V4(o) => o[0] == 127,
            VirtIp::V6(s) => s == [0, 0, 0, 0, 0, 0, 0, 1],
        }
    }

    /// Returns the deterministic unique cluster IPv4 address `10.<b1>.<b2>.<b3>` for `node`.
    pub fn node_cluster_ipv4(node: NodeId) -> Self {
        let id = node.0.saturating_add(1).min(0x00FF_FFFF);
        VirtIp::V4([
            10,
            ((id >> 16) & 0xFF) as u8,
            ((id >> 8) & 0xFF) as u8,
            (id & 0xFF) as u8,
        ])
    }

    /// Returns the deterministic unique cluster IPv6 address `fd00::<id+1>` for `node`.
    pub fn node_cluster_ipv6(node: NodeId) -> Self {
        let host = node.0.saturating_add(1).min(u32::from(u16::MAX)) as u16;
        VirtIp::V6([0xfd00, 0, 0, 0, 0, 0, 0, host])
    }
}

/// Per-node virtual network namespace descriptor (isolated loopback + unique `10.0.<hi>.<lo>` IP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeNetNs {
    /// Owning cluster node identifier.
    pub node: NodeId,
    /// Unique routable cluster IPv4 address (`10.0.<hi>.<lo>`).
    pub cluster_ip: VirtIp,
    /// Node-private IPv4 loopback (`127.0.0.1`).
    pub loopback_v4: VirtIp,
    /// Node-private IPv6 loopback (`::1`).
    pub loopback_v6: VirtIp,
}

impl NodeNetNs {
    /// Constructs the canonical deterministic network namespace for `node`.
    pub fn for_node(node: NodeId) -> Self {
        Self {
            node,
            cluster_ip: VirtIp::node_cluster_ipv4(node),
            loopback_v4: VirtIp::loopback(false),
            loopback_v6: VirtIp::loopback(true),
        }
    }
}

/// RFC 9293 TCP connection state derived from [`TcpPhase`] and half-close flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpRfcState {
    /// Socket is closed or unbound.
    Closed,
    /// Socket is actively listening for inbound SYNs.
    Listen,
    /// Outbound SYN sent; awaiting handshake completion.
    SynSent,
    /// Inbound SYN accepted into listener backlog; awaiting `accept()`.
    SynReceived,
    /// Full-duplex established TCP connection.
    Established,
    /// Local write side closed (`FIN` sent); awaiting peer `FIN`.
    FinWait1,
    /// Local write side closed and peer acknowledged; awaiting peer `FIN`.
    FinWait2,
    /// Peer sent `FIN`; local write side still open.
    CloseWait,
    /// Both peers sent `FIN` concurrently.
    Closing,
    /// Peer sent `FIN` and local side closed; awaiting final drain.
    LastAck,
    /// Connection fully closed and eligible for active socket GC.
    TimeWait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
/// Virtual `(ip, port)` socket endpoint.
pub struct VirtAddr {
    /// Virtual IP address.
    pub ip: VirtIp,
    /// Virtual TCP/UDP port number.
    pub port: u16,
}

impl VirtAddr {
    /// Constructs an IPv4 [`VirtAddr`].
    pub fn v4(ip: [u8; 4], port: u16) -> Self {
        Self {
            ip: VirtIp::V4(ip),
            port,
        }
    }

    /// Constructs an IPv6 [`VirtAddr`].
    pub fn v6(ip: [u16; 8], port: u16) -> Self {
        Self {
            ip: VirtIp::V6(ip),
            port,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Deterministic socket error codes mapped to WASI 0.2/0.3 network errors.
pub enum SocketErr {
    /// Socket is not in a valid FSM state for the requested operation.
    InvalidState,
    /// Local `(ip, port)` is already bound by another live socket.
    AddressInUse,
    /// Remote endpoint has no listening socket on the target port.
    ConnectionRefused,
    /// Connection was reset by peer crash or partition timeout.
    ConnectionReset,
    /// Operation cannot complete immediately; caller must poll and retry.
    WouldBlock,
    /// Unknown [`SocketId`] or DNS hostname not found.
    NotFound,
    /// Invalid option value, address family mismatch, or bad argument.
    InvalidArgument,
    /// Socket has already been closed or shut down.
    Closed,
}

/// Explicit WASI 0.2 TCP socket phase FSM (Blueprint Hole #7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpPhase {
    /// Newly created socket not yet bound to any address.
    Unbound,
    /// Async bind started; awaiting `finish_bind`.
    Binding {
        /// Pending local address.
        local: VirtAddr,
    },
    /// Bound to a local address, ready to `listen` or `connect`.
    Bound {
        /// Bound local address.
        local: VirtAddr,
    },
    /// Async listen started; awaiting `finish_listen`.
    ListenPending {
        /// Bound local address.
        local: VirtAddr,
        /// Pending accept-queue backlog limit.
        backlog: usize,
    },
    /// Actively accepting incoming TCP connections.
    Listening {
        /// Listening local address.
        local: VirtAddr,
        /// Maximum queued pending connections.
        backlog: usize,
    },
    /// Outbound TCP handshake in progress; awaiting `finish_connect`.
    Connecting {
        /// Local endpoint address.
        local: VirtAddr,
        /// Target remote endpoint address.
        remote: VirtAddr,
    },
    /// Full-duplex established TCP stream linked to `peer`.
    Connected {
        /// Local endpoint address.
        local: VirtAddr,
        /// Remote endpoint address.
        remote: VirtAddr,
        /// Peer socket handle inside [`DetSocketHub`].
        peer: SocketId,
    },
    /// Closed TCP socket.
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Per-socket TCP configuration options (keepalive, hop limit, buffer sizes, backlog).
pub struct TcpSocketOptions {
    /// Whether TCP keep-alive probes are enabled.
    pub keep_alive_enabled: bool,
    /// Idle duration before sending the first keep-alive probe (ns).
    pub keep_alive_idle_ns: u64,
    /// Interval between subsequent keep-alive probes (ns).
    pub keep_alive_interval_ns: u64,
    /// Number of unacknowledged keep-alive probes before dropping the connection.
    pub keep_alive_count: u32,
    /// IP TTL / hop limit (`1..=255`).
    pub hop_limit: u8,
    /// Receive buffer capacity hint (bytes).
    pub recv_buf_size: u64,
    /// Send buffer capacity hint (bytes).
    pub send_buf_size: u64,
    /// Maximum pending connection backlog for listening sockets.
    pub listen_backlog_size: u64,
}

impl Default for TcpSocketOptions {
    fn default() -> Self {
        Self {
            keep_alive_enabled: false,
            keep_alive_idle_ns: 7_200_000_000_000,
            keep_alive_interval_ns: 75_000_000_000,
            keep_alive_count: 9,
            hop_limit: 64,
            recv_buf_size: 65536,
            send_buf_size: 65536,
            listen_backlog_size: 128,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TcpSocketState {
    owner: NodeId,
    is_v6: bool,
    phase: TcpPhase,
    accept_queue: VecDeque<SocketId>,
    recv_buf: VecDeque<u8>,
    in_flight: VecDeque<(SimTimeNs, Vec<u8>)>,
    read_shutdown: bool,
    write_shutdown: bool,
    peer_closed: bool,
    peer_reset: bool,
    #[serde(default)]
    last_activity_ns: u64,
    #[serde(default)]
    pending_fin: Option<(SimTimeNs, NodeId)>,
    #[serde(default)]
    pending_rst: Option<(SimTimeNs, NodeId)>,
    #[serde(default)]
    connect_ready_at: Option<SimTimeNs>,
    #[serde(default)]
    connect_ready_notified: bool,
    #[serde(default)]
    ever_connected: bool,
    #[serde(default)]
    in_accept_queue: bool,
    options: TcpSocketOptions,
}

/// Explicit WASI 0.2 UDP socket phase FSM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UdpPhase {
    /// Newly created UDP socket not yet bound.
    Unbound,
    /// Async bind started; awaiting `udp_finish_bind`.
    Binding {
        /// Pending local address.
        local: VirtAddr,
    },
    /// Bound UDP socket optionally connected to a single `remote` peer.
    Bound {
        /// Bound local address.
        local: VirtAddr,
        /// Optional connected remote peer address.
        remote: Option<VirtAddr>,
    },
    /// Closed UDP socket.
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Single queued UDP datagram with its sender endpoint.
pub struct UdpDatagram {
    /// Datagram payload bytes.
    pub data: Vec<u8>,
    /// Sender or destination address.
    pub remote: VirtAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Per-socket UDP configuration options (unicast hop limit, buffer sizes).
pub struct UdpSocketOptions {
    /// IP unicast TTL / hop limit (`1..=255`).
    pub unicast_hop_limit: u8,
    /// Receive buffer capacity hint (bytes).
    pub recv_buf_size: u64,
    /// Send buffer capacity hint (bytes).
    pub send_buf_size: u64,
}

impl Default for UdpSocketOptions {
    fn default() -> Self {
        Self {
            unicast_hop_limit: 64,
            recv_buf_size: 65536,
            send_buf_size: 65536,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UdpSocketState {
    owner: NodeId,
    is_v6: bool,
    phase: UdpPhase,
    recv_queue: VecDeque<UdpDatagram>,
    #[serde(default)]
    in_flight: Vec<(SimTimeNs, UdpDatagram, NodeId)>,
    options: UdpSocketOptions,
}

/// VOPR-style network pathology knobs applied strictly to **UDP** datagrams
/// (never violating TCP's reliable in-order byte-stream contract).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpPathologyConfig {
    /// Probability (`0..=1_000_000`) of silently dropping an outbound UDP datagram.
    pub loss_ppm: u32,
    /// Probability (`0..=1_000_000`) of duplicating (replaying) a delivered UDP datagram.
    pub duplicate_ppm: u32,
    /// Maximum random delivery jitter in nanoseconds applied to cross-node UDP datagrams.
    #[serde(default)]
    pub max_jitter_ns: u64,
}

/// Protocol-honest network pathology knobs applied to **TCP** streams.
///
/// Translates link pathologies into strictly RFC-valid TCP effects (monotonic delivery jitter,
/// asymmetric link-clog stalls, half-open `RST`, and adversarial short-`read()` chunking)
/// without ever corrupting, dropping, or reordering bytes inside an established stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpPathologyConfig {
    /// Maximum additional monotonic delivery jitter in nanoseconds (`0` disables jitter).
    pub max_jitter_ns: u64,
    /// Probability (`0..=1_000_000`) of triggering a link-clog burst on send.
    pub clog_prob_ppm: u32,
    /// Duration of a triggered link clog in virtual nanoseconds.
    pub clog_duration_ns: u64,
    /// Optional cap on bytes returned per `recv()` call (tests guest partial-read framing).
    pub max_read_chunk_bytes: Option<usize>,
    /// Probability (`0..=1_000_000`) of injecting a half-open TCP `ConnectionReset` on send.
    pub rst_prob_ppm: u32,
}

/// FoundationDB-style SwizzleClog configuration cycling rolling asymmetric link clogs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SwizzleClogConfig {
    /// Duration of each individual link clog in virtual nanoseconds.
    pub clog_duration_ns: u64,
    /// Maximum number of directed links clogged per swizzle wave.
    pub max_clogged_links: usize,
}

impl Default for SwizzleClogConfig {
    fn default() -> Self {
        Self {
            clog_duration_ns: 250_000_000, // 250ms
            max_clogged_links: 2,
        }
    }
}

/// HotOS '17 grey-failure pathology configuration layered onto [`DetSocketHub`].
///
/// Models asymmetric one-way link stalls/drops, deterministic Pareto heavy-tail latency,
/// slow-loris 1-byte TCP trickle links, and per-link token-bucket bandwidth congestion.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GreyFailureConfig {
    /// Directed links `(src -> dst)` experiencing silent one-way drops/stalls while reverse stays healthy.
    pub asymmetric_drop_links: BTreeSet<(NodeId, NodeId)>,
    /// Directed links `(src -> dst)` throttled to slow-loris 1-byte TCP receive chunks.
    pub slow_loris_links: BTreeSet<(NodeId, NodeId)>,
    /// Pareto tail-latency scale parameter in nanoseconds (`0` disables Pareto tail).
    pub pareto_scale_ns: u64,
    /// Pareto shape parameter `alpha * 100` (e.g. `150` = alpha `1.5`, clamped to `>= 105`).
    pub pareto_alpha_x100: u32,
    /// Upper clamp for a single Pareto tail sample in nanoseconds.
    pub pareto_max_ns: u64,
    /// Optional per-directed-link token-bucket bandwidth limit in bytes/sec (`0` = unlimited).
    pub bandwidth_bytes_per_sec: u64,
    /// Token-bucket burst capacity in bytes (used when `bandwidth_bytes_per_sec > 0`).
    pub burst_bytes: usize,
}

/// Deterministic token-bucket state per directed link `(src -> dst)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct TokenBucketState {
    tokens: u64,
    last_refill_ns: u64,
    #[serde(default)]
    remainder_ns_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Deep deterministic snapshot of all sockets, in-flight queues, partitions, and DNS records.
pub struct DetSocketHubSnapshot {
    next_id: u32,
    next_ephemeral_port: u16,
    max_recv_buf_bytes: usize,
    default_delay_ns: u64,
    sockets: BTreeMap<SocketId, TcpSocketState>,
    listeners: BTreeMap<(NodeId, VirtAddr), SocketId>,
    bound_addrs: BTreeMap<(NodeId, VirtAddr), SocketId>,
    #[serde(default)]
    loopback_isolated: bool,
    udp_sockets: BTreeMap<SocketId, UdpSocketState>,
    udp_bound: BTreeMap<(NodeId, VirtAddr), SocketId>,
    #[serde(default)]
    last_now_ns: u64,
    isolated_nodes: BTreeSet<NodeId>,
    dns_hosts: BTreeMap<String, Vec<VirtIp>>,
    udp_pathology: UdpPathologyConfig,
    tcp_pathology: TcpPathologyConfig,
    #[serde(default)]
    grey_failure: GreyFailureConfig,
    #[serde(default)]
    link_buckets: BTreeMap<(NodeId, NodeId), TokenBucketState>,
    clogged_links: BTreeMap<(NodeId, NodeId), SimTimeNs>,
    pathology_rng: DetRngState,
}

/// Deterministic virtual TCP & UDP socket hub implementing the WASI 0.2 multi-step FSM
/// (`start_bind -> finish_bind -> start_listen -> finish_listen`, `start_connect -> finish_connect`,
/// and UDP `start_bind -> finish_bind -> stream -> send/receive`).
///
/// Uses `BTreeMap`/`BTreeSet` exclusively — zero OS sockets, zero `HashMap`, full snapshot/restore.
#[derive(Debug, Clone)]
pub struct DetSocketHub {
    next_id: u32,
    next_ephemeral_port: u16,
    max_recv_buf_bytes: usize,
    default_delay_ns: u64,
    sockets: BTreeMap<SocketId, TcpSocketState>,
    listeners: BTreeMap<(NodeId, VirtAddr), SocketId>,
    bound_addrs: BTreeMap<(NodeId, VirtAddr), SocketId>,
    loopback_isolated: bool,
    udp_sockets: BTreeMap<SocketId, UdpSocketState>,
    udp_bound: BTreeMap<(NodeId, VirtAddr), SocketId>,
    last_now_ns: u64,
    isolated_nodes: BTreeSet<NodeId>,
    dns_hosts: BTreeMap<String, Vec<VirtIp>>,
    udp_pathology: UdpPathologyConfig,
    tcp_pathology: TcpPathologyConfig,
    grey_failure: GreyFailureConfig,
    link_buckets: BTreeMap<(NodeId, NodeId), TokenBucketState>,
    clogged_links: BTreeMap<(NodeId, NodeId), SimTimeNs>,
    pathology_rng: DetRng,
}

impl Default for DetSocketHub {
    fn default() -> Self {
        Self::new()
    }
}

impl DetSocketHub {
    /// Creates an empty [`DetSocketHub`] with default 64 KiB receive buffers and zero latency.
    pub fn new() -> Self {
        Self {
            next_id: 1,
            next_ephemeral_port: 49152,
            max_recv_buf_bytes: 65536,
            default_delay_ns: 0,
            sockets: BTreeMap::new(),
            listeners: BTreeMap::new(),
            bound_addrs: BTreeMap::new(),
            loopback_isolated: false,
            udp_sockets: BTreeMap::new(),
            udp_bound: BTreeMap::new(),
            last_now_ns: 0,
            isolated_nodes: BTreeSet::new(),
            dns_hosts: BTreeMap::new(),
            udp_pathology: UdpPathologyConfig::default(),
            tcp_pathology: TcpPathologyConfig::default(),
            grey_failure: GreyFailureConfig::default(),
            link_buckets: BTreeMap::new(),
            clogged_links: BTreeMap::new(),
            pathology_rng: Seed64(1).derive_net_rng(),
        }
    }

    /// Captures a bit-exact [`DetSocketHubSnapshot`] for time-travel rollback.
    pub fn snapshot(&self) -> DetSocketHubSnapshot {
        DetSocketHubSnapshot {
            next_id: self.next_id,
            next_ephemeral_port: self.next_ephemeral_port,
            max_recv_buf_bytes: self.max_recv_buf_bytes,
            default_delay_ns: self.default_delay_ns,
            sockets: self.sockets.clone(),
            listeners: self.listeners.clone(),
            bound_addrs: self.bound_addrs.clone(),
            loopback_isolated: self.loopback_isolated,
            udp_sockets: self.udp_sockets.clone(),
            udp_bound: self.udp_bound.clone(),
            last_now_ns: self.last_now_ns,
            isolated_nodes: self.isolated_nodes.clone(),
            dns_hosts: self.dns_hosts.clone(),
            udp_pathology: self.udp_pathology.clone(),
            tcp_pathology: self.tcp_pathology.clone(),
            grey_failure: self.grey_failure.clone(),
            link_buckets: self.link_buckets.clone(),
            clogged_links: self.clogged_links.clone(),
            pathology_rng: self.pathology_rng.snapshot(),
        }
    }

    /// Restores [`DetSocketHub`] state from a previously captured snapshot.
    pub fn restore(&mut self, snap: &DetSocketHubSnapshot) {
        self.next_id = snap.next_id;
        self.next_ephemeral_port = snap.next_ephemeral_port;
        self.max_recv_buf_bytes = snap.max_recv_buf_bytes;
        self.default_delay_ns = snap.default_delay_ns;
        self.sockets = snap.sockets.clone();
        self.listeners = snap.listeners.clone();
        self.bound_addrs = snap.bound_addrs.clone();
        self.loopback_isolated = snap.loopback_isolated;
        self.udp_sockets = snap.udp_sockets.clone();
        self.udp_bound = snap.udp_bound.clone();
        self.last_now_ns = snap.last_now_ns;
        self.isolated_nodes = snap.isolated_nodes.clone();
        self.dns_hosts = snap.dns_hosts.clone();
        self.udp_pathology = snap.udp_pathology.clone();
        self.tcp_pathology = snap.tcp_pathology.clone();
        self.grey_failure = snap.grey_failure.clone();
        self.link_buckets = snap.link_buckets.clone();
        self.clogged_links = snap.clogged_links.clone();
        self.pathology_rng = DetRng::restore(&snap.pathology_rng);
    }

    fn hash_addr(h: &mut blake3::Hasher, a: &VirtAddr) {
        match a.ip {
            VirtIp::V4(octets) => {
                h.update(&[4]);
                h.update(&octets);
            }
            VirtIp::V6(segs) => {
                h.update(&[6]);
                for s in segs {
                    h.update(&s.to_le_bytes());
                }
            }
        }
        h.update(&a.port.to_le_bytes());
    }

    fn hash_tcp_socket(h: &mut blake3::Hasher, id: SocketId, st: &TcpSocketState) {
        h.update(&id.0.to_le_bytes());
        h.update(&st.owner.0.to_le_bytes());
        h.update(&[st.is_v6 as u8]);
        match &st.phase {
            TcpPhase::Unbound => {
                h.update(&[0]);
            }
            TcpPhase::Binding { local } => {
                h.update(&[1]);
                Self::hash_addr(h, local);
            }
            TcpPhase::Bound { local } => {
                h.update(&[2]);
                Self::hash_addr(h, local);
            }
            TcpPhase::ListenPending { local, backlog } => {
                h.update(&[3]);
                Self::hash_addr(h, local);
                h.update(&(*backlog as u64).to_le_bytes());
            }
            TcpPhase::Listening { local, backlog } => {
                h.update(&[4]);
                Self::hash_addr(h, local);
                h.update(&(*backlog as u64).to_le_bytes());
            }
            TcpPhase::Connecting { local, remote } => {
                h.update(&[5]);
                Self::hash_addr(h, local);
                Self::hash_addr(h, remote);
            }
            TcpPhase::Connected {
                local,
                remote,
                peer,
            } => {
                h.update(&[6]);
                Self::hash_addr(h, local);
                Self::hash_addr(h, remote);
                h.update(&peer.0.to_le_bytes());
            }
            TcpPhase::Closed => {
                h.update(&[7]);
            }
        }
        h.update(&(st.accept_queue.len() as u64).to_le_bytes());
        for acc in &st.accept_queue {
            h.update(&acc.0.to_le_bytes());
        }
        h.update(&(st.in_flight.len() as u64).to_le_bytes());
        for (at, seg) in &st.in_flight {
            h.update(&at.0.to_le_bytes());
            h.update(&(seg.len() as u64).to_le_bytes());
            h.update(seg);
        }
        h.update(&(st.recv_buf.len() as u64).to_le_bytes());
        let (a, b) = st.recv_buf.as_slices();
        h.update(a);
        h.update(b);
        h.update(&[
            u8::from(st.read_shutdown),
            u8::from(st.write_shutdown),
            u8::from(st.peer_closed),
            u8::from(st.peer_reset),
            u8::from(st.ever_connected),
            u8::from(st.in_accept_queue),
            u8::from(st.options.keep_alive_enabled),
            st.options.hop_limit,
        ]);
        h.update(&st.options.keep_alive_idle_ns.to_le_bytes());
        h.update(&st.options.keep_alive_interval_ns.to_le_bytes());
        h.update(&st.options.keep_alive_count.to_le_bytes());
        h.update(&st.options.recv_buf_size.to_le_bytes());
        h.update(&st.options.send_buf_size.to_le_bytes());
        h.update(&st.options.listen_backlog_size.to_le_bytes());
        h.update(&st.last_activity_ns.to_le_bytes());
        for opt in [st.pending_fin, st.pending_rst] {
            match opt {
                Some((at, src_owner)) => {
                    h.update(&[1]);
                    h.update(&at.0.to_le_bytes());
                    h.update(&src_owner.0.to_le_bytes());
                }
                None => {
                    h.update(&[0]);
                }
            }
        }
        match st.connect_ready_at {
            Some(at) => {
                h.update(&[1]);
                h.update(&at.0.to_le_bytes());
            }
            None => {
                h.update(&[0]);
            }
        }
        h.update(&[u8::from(st.connect_ready_notified)]);
    }

    fn hash_udp_socket(h: &mut blake3::Hasher, id: SocketId, st: &UdpSocketState) {
        h.update(&id.0.to_le_bytes());
        h.update(&st.owner.0.to_le_bytes());
        h.update(&[st.is_v6 as u8]);
        match &st.phase {
            UdpPhase::Unbound => {
                h.update(&[0]);
            }
            UdpPhase::Binding { local } => {
                h.update(&[1]);
                Self::hash_addr(h, local);
            }
            UdpPhase::Bound { local, remote } => {
                h.update(&[2]);
                Self::hash_addr(h, local);
                match remote {
                    None => {
                        h.update(&[0]);
                    }
                    Some(r) => {
                        h.update(&[1]);
                        Self::hash_addr(h, r);
                    }
                }
            }
            UdpPhase::Closed => {
                h.update(&[3]);
            }
        }
        h.update(&(st.recv_queue.len() as u64).to_le_bytes());
        for d in &st.recv_queue {
            Self::hash_addr(h, &d.remote);
            h.update(&(d.data.len() as u64).to_le_bytes());
            h.update(&d.data);
        }
        h.update(&[st.options.unicast_hop_limit]);
        h.update(&st.options.recv_buf_size.to_le_bytes());
        h.update(&st.options.send_buf_size.to_le_bytes());
        h.update(&(st.in_flight.len() as u64).to_le_bytes());
        for (at, d, src_owner) in &st.in_flight {
            h.update(&at.0.to_le_bytes());
            h.update(&src_owner.0.to_le_bytes());
            Self::hash_addr(h, &d.remote);
            h.update(&(d.data.len() as u64).to_le_bytes());
            h.update(&d.data);
        }
    }

    fn hash_pathology_and_links(&self, h: &mut blake3::Hasher) {
        h.update(&self.udp_pathology.loss_ppm.to_le_bytes());
        h.update(&self.udp_pathology.duplicate_ppm.to_le_bytes());
        h.update(&self.udp_pathology.max_jitter_ns.to_le_bytes());
        h.update(&self.tcp_pathology.max_jitter_ns.to_le_bytes());
        h.update(&self.tcp_pathology.clog_prob_ppm.to_le_bytes());
        h.update(&self.tcp_pathology.clog_duration_ns.to_le_bytes());
        match self.tcp_pathology.max_read_chunk_bytes {
            Some(cap) => {
                h.update(&[1]);
                h.update(&(cap as u64).to_le_bytes());
            }
            None => {
                h.update(&[0]);
            }
        }
        h.update(&self.tcp_pathology.rst_prob_ppm.to_le_bytes());
        h.update(&(self.clogged_links.len() as u64).to_le_bytes());
        for ((a, b), until) in &self.clogged_links {
            h.update(&a.0.to_le_bytes());
            h.update(&b.0.to_le_bytes());
            h.update(&until.0.to_le_bytes());
        }
        h.update(&[u8::from(self.loopback_isolated)]);
        h.update(&(self.grey_failure.asymmetric_drop_links.len() as u64).to_le_bytes());
        for (a, b) in &self.grey_failure.asymmetric_drop_links {
            h.update(&a.0.to_le_bytes());
            h.update(&b.0.to_le_bytes());
        }
        h.update(&(self.grey_failure.slow_loris_links.len() as u64).to_le_bytes());
        for (a, b) in &self.grey_failure.slow_loris_links {
            h.update(&a.0.to_le_bytes());
            h.update(&b.0.to_le_bytes());
        }
        h.update(&self.grey_failure.pareto_scale_ns.to_le_bytes());
        h.update(&self.grey_failure.pareto_alpha_x100.to_le_bytes());
        h.update(&self.grey_failure.pareto_max_ns.to_le_bytes());
        h.update(&self.grey_failure.bandwidth_bytes_per_sec.to_le_bytes());
        h.update(&(self.grey_failure.burst_bytes as u64).to_le_bytes());
        h.update(&(self.link_buckets.len() as u64).to_le_bytes());
        for ((a, b), tb) in &self.link_buckets {
            h.update(&a.0.to_le_bytes());
            h.update(&b.0.to_le_bytes());
            h.update(&tb.tokens.to_le_bytes());
            h.update(&tb.last_refill_ns.to_le_bytes());
            h.update(&tb.remainder_ns_bytes.to_le_bytes());
        }
        let rng_snap = self.pathology_rng.snapshot();
        h.update(&rng_snap.seed);
        h.update(&rng_snap.word_pos.to_le_bytes());
        h.update(&rng_snap.stream.to_le_bytes());
        let rng_ver: u8 = match rng_snap.version {
            detwasm_types::RngVersion::V1LegacyModulo => 1,
            detwasm_types::RngVersion::V2LemireUnbiased => 2,
        };
        h.update(&[rng_ver]);
    }

    /// Computes the canonical BLAKE3 Merkle digest of all sockets, queues, partitions, and DNS state.
    pub fn merkle_root(&self) -> PageHash {
        let mut h = blake3::Hasher::new();
        h.update(b"detwasm-sockets-v8");
        h.update(&(self.max_recv_buf_bytes as u64).to_le_bytes());
        h.update(&self.default_delay_ns.to_le_bytes());
        h.update(&self.next_id.to_le_bytes());
        h.update(&self.next_ephemeral_port.to_le_bytes());

        h.update(&(self.sockets.len() as u64).to_le_bytes());
        for (&id, st) in &self.sockets {
            Self::hash_tcp_socket(&mut h, id, st);
        }
        for map in [&self.listeners, &self.bound_addrs] {
            h.update(&(map.len() as u64).to_le_bytes());
            for ((node, addr), sid) in map {
                h.update(&node.0.to_le_bytes());
                Self::hash_addr(&mut h, addr);
                h.update(&sid.0.to_le_bytes());
            }
        }
        h.update(&(self.udp_sockets.len() as u64).to_le_bytes());
        for (&id, st) in &self.udp_sockets {
            Self::hash_udp_socket(&mut h, id, st);
        }
        h.update(&(self.udp_bound.len() as u64).to_le_bytes());
        for ((node, addr), sid) in &self.udp_bound {
            h.update(&node.0.to_le_bytes());
            Self::hash_addr(&mut h, addr);
            h.update(&sid.0.to_le_bytes());
        }
        h.update(&self.last_now_ns.to_le_bytes());
        h.update(&(self.isolated_nodes.len() as u64).to_le_bytes());
        for n in &self.isolated_nodes {
            h.update(&n.0.to_le_bytes());
        }
        h.update(&(self.dns_hosts.len() as u64).to_le_bytes());
        for (name, ips) in &self.dns_hosts {
            h.update(&(name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
            h.update(&(ips.len() as u64).to_le_bytes());
            for ip in ips {
                Self::hash_addr(&mut h, &VirtAddr { ip: *ip, port: 0 });
            }
        }
        self.hash_pathology_and_links(&mut h);
        PageHash(*h.finalize().as_bytes())
    }

    /// Enables or disables per-node `NodeNetNs` loopback isolation (`127.0.0.1`/`::1` scoped per node).
    pub fn set_loopback_isolated(&mut self, isolated: bool) {
        self.loopback_isolated = isolated;
    }

    /// Registers a node's deterministic [`NodeNetNs`] (`10.0.<hi>.<lo>` / `fd00::` cluster IPs + `node-{id}` DNS).
    pub fn register_node_netns(&mut self, node: NodeId) -> NodeNetNs {
        let ns = NodeNetNs::for_node(node);
        let mut addrs = vec![ns.cluster_ip];
        // `node_cluster_ipv6` represents IDs `0..=65534` uniquely (`fd00::1..=fd00::ffff`);
        // omit IPv6 for `>= 65535` to avoid advertising a truncated alias to NodeId(65534).
        if node.0 <= 65_534 {
            addrs.push(VirtIp::node_cluster_ipv6(node));
        }
        self.dns_hosts.insert(format!("node-{}", node.0), addrs);
        ns
    }

    /// Configures HotOS '17 grey-failure pathologies (asymmetric drops, Pareto tail, slow-loris, bandwidth).
    pub fn set_grey_failure(&mut self, cfg: GreyFailureConfig) {
        self.grey_failure = cfg;
    }

    /// Returns the active [`GreyFailureConfig`].
    pub fn grey_failure(&self) -> &GreyFailureConfig {
        &self.grey_failure
    }

    /// FoundationDB-style SwizzleClog wave: deterministically clogs up to `cfg.max_clogged_links`
    /// directed cross-node links for `cfg.clog_duration_ns`, returning the newly clogged links.
    pub fn swizzle_clog_step(
        &mut self,
        nodes: &[NodeId],
        now: SimTimeNs,
        cfg: &SwizzleClogConfig,
    ) -> Vec<(NodeId, NodeId)> {
        // Expire completed clogs first so waves cleanly rotate across links.
        self.clogged_links.retain(|_, until| *until > now);
        let unique_nodes: Vec<NodeId> = nodes
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unique_nodes.len() < 2 || cfg.max_clogged_links == 0 || cfg.clog_duration_ns == 0 {
            return Vec::new();
        }
        let mut pairs: Vec<(NodeId, NodeId)> = Vec::new();
        for &a in &unique_nodes {
            for &b in &unique_nodes {
                if a != b {
                    pairs.push((a, b));
                }
            }
        }
        let mut chosen = Vec::new();
        let target = cfg.max_clogged_links.min(pairs.len());
        let until = now.saturating_add(cfg.clog_duration_ns);
        for _ in 0..target {
            if pairs.is_empty() {
                break;
            }
            let idx = self
                .pathology_rng
                .gen_range_u64(0, (pairs.len() as u64).saturating_sub(1))
                as usize;
            let (src, dst) = pairs.swap_remove(idx);
            self.clog_link(src, dst, until);
            chosen.push((src, dst));
        }
        chosen
    }

    /// Returns the RFC 9293 TCP connection state of `id`.
    pub fn tcp_rfc_state(&self, id: SocketId) -> Option<TcpRfcState> {
        let st = self.sockets.get(&id)?;
        Some(match st.phase {
            TcpPhase::Unbound | TcpPhase::Binding { .. } | TcpPhase::Bound { .. } => {
                TcpRfcState::Closed
            }
            TcpPhase::ListenPending { .. } | TcpPhase::Listening { .. } => TcpRfcState::Listen,
            TcpPhase::Connecting { .. } => TcpRfcState::SynSent,
            TcpPhase::Connected { peer, .. } => {
                if st.in_accept_queue {
                    return Some(TcpRfcState::SynReceived);
                }
                // Outbound segments/FIN are queued on the peer socket's inbound queues.
                let outbound_in_flight = self
                    .sockets
                    .get(&peer)
                    .is_some_and(|p| !p.in_flight.is_empty() || p.pending_fin.is_some());
                match (st.write_shutdown, st.peer_closed) {
                    (false, false) => TcpRfcState::Established,
                    (true, false) => {
                        if outbound_in_flight {
                            TcpRfcState::FinWait1
                        } else {
                            TcpRfcState::FinWait2
                        }
                    }
                    (false, true) => TcpRfcState::CloseWait,
                    (true, true) => {
                        if outbound_in_flight {
                            TcpRfcState::Closing
                        } else {
                            TcpRfcState::LastAck
                        }
                    }
                }
            }
            TcpPhase::Closed => {
                if st.ever_connected && !st.peer_reset {
                    TcpRfcState::TimeWait
                } else {
                    TcpRfcState::Closed
                }
            }
        })
    }

    /// Active socket GC: reclaims closed TCP sockets (whose peer is no longer connected to them)
    /// and closed UDP sockets to keep long-running cluster simulations memory-bounded.
    pub fn gc_closed_sockets(&mut self) -> usize {
        let referenced_peers: BTreeSet<SocketId> = self
            .sockets
            .values()
            .filter_map(|st| match st.phase {
                TcpPhase::Connected { peer, .. } => Some(peer),
                _ => None,
            })
            .collect();
        let tcp_dead: Vec<SocketId> = self
            .sockets
            .iter()
            .filter(|(id, st)| st.phase == TcpPhase::Closed && !referenced_peers.contains(id))
            .map(|(id, _)| *id)
            .collect();
        for id in &tcp_dead {
            self.sockets.remove(id);
        }
        let udp_dead: Vec<SocketId> = self
            .udp_sockets
            .iter()
            .filter(|(_, st)| st.phase == UdpPhase::Closed)
            .map(|(id, _)| *id)
            .collect();
        for id in &udp_dead {
            self.udp_sockets.remove(id);
        }
        tcp_dead.len() + udp_dead.len()
    }

    /// Configure per-socket TCP receive-buffer capacity for deterministic backpressure.
    pub fn set_max_recv_buf_bytes(&mut self, cap: usize) {
        self.max_recv_buf_bytes = cap.max(1);
    }

    /// Configure virtual TCP propagation delay (nanoseconds) while preserving strict contiguous FIFO order.
    pub fn set_default_delay_ns(&mut self, delay_ns: u64) {
        self.default_delay_ns = delay_ns;
    }

    /// Re-seeds the isolated deterministic PRNG governing TCP/UDP network pathologies.
    pub fn set_pathology_seed(&mut self, seed: Seed64) {
        self.pathology_rng = seed.derive_net_rng();
    }

    /// Configures protocol-honest UDP datagram pathologies (drop / duplicate).
    pub fn set_udp_pathology(&mut self, cfg: UdpPathologyConfig) {
        self.udp_pathology = cfg;
    }

    /// Returns the active UDP pathology configuration.
    pub fn udp_pathology(&self) -> &UdpPathologyConfig {
        &self.udp_pathology
    }

    /// Configures protocol-honest TCP stream pathologies (monotonic jitter, clogging, short reads, RST).
    pub fn set_tcp_pathology(&mut self, cfg: TcpPathologyConfig) {
        self.tcp_pathology = cfg;
    }

    /// Returns the active TCP pathology configuration.
    pub fn tcp_pathology(&self) -> &TcpPathologyConfig {
        &self.tcp_pathology
    }

    /// Clogs directed link `(src -> dst)` until virtual timestamp `until`, stalling TCP delivery monotonically.
    pub fn clog_link(&mut self, src: NodeId, dst: NodeId, until: SimTimeNs) {
        let entry = self.clogged_links.entry((src, dst)).or_insert(until);
        if until > *entry {
            *entry = until;
        }
    }

    /// Returns `true` if directed link `(src -> dst)` is currently clogged at virtual time `now`.
    pub fn is_link_clogged(&self, src: NodeId, dst: NodeId, now: SimTimeNs) -> bool {
        self.clogged_links
            .get(&(src, dst))
            .is_some_and(|&until| until > now)
    }

    /// Promote all in-flight TCP segments with `deliver_at <= now` into peer `recv_buf` in strict FIFO order,
    /// respecting active link partitions and clogs.
    /// Evaluates TCP keep-alive idle/probe deadlines against virtual time `now`.
    ///
    /// For every connected TCP socket with `keep_alive_enabled`, once
    /// `now >= last_activity_ns + keep_alive_idle_ns + keep_alive_interval_ns * keep_alive_count`,
    /// unreachable peers (closed, reset, partitioned, or clogged) trigger `peer_reset = true` and
    /// their [`SocketId`]s are returned; reachable peers refresh `last_activity_ns = now`.
    pub fn evaluate_keep_alives(&mut self, now: SimTimeNs) -> Vec<SocketId> {
        self.last_now_ns = self.last_now_ns.max(now.0);
        let mut reset_ids = Vec::new();
        let ids: Vec<SocketId> = self.sockets.keys().copied().collect();
        for id in ids {
            let (owner, peer, opts, last_act) = match self.sockets.get(&id) {
                Some(st)
                    if st.options.keep_alive_enabled
                        && !st.peer_reset
                        && matches!(st.phase, TcpPhase::Connected { .. }) =>
                {
                    let TcpPhase::Connected { peer, .. } = st.phase else {
                        continue;
                    };
                    (st.owner, peer, st.options, st.last_activity_ns)
                }
                _ => continue,
            };
            let probe_span = opts
                .keep_alive_interval_ns
                .saturating_mul(u64::from(opts.keep_alive_count));
            let deadline = last_act
                .saturating_add(opts.keep_alive_idle_ns)
                .saturating_add(probe_span);
            if now.0 < deadline {
                continue;
            }
            let peer_reachable = matches!(
                self.sockets.get(&peer),
                Some(p)
                    if matches!(p.phase, TcpPhase::Connected { .. })
                        && !p.peer_reset
                        && !(owner != p.owner && (opts.hop_limit <= 1 || p.options.hop_limit <= 1))
                        && !self.is_link_blocked(owner, p.owner)
                        && !self.is_link_blocked(p.owner, owner)
                        && !self.is_link_clogged(owner, p.owner, now)
                        && !self.is_link_clogged(p.owner, owner, now)
            );
            if let Some(st) = self.sockets.get_mut(&id) {
                if peer_reachable {
                    st.last_activity_ns = now.0;
                } else {
                    st.peer_reset = true;
                    reset_ids.push(id);
                }
            }
        }
        reset_ids
    }

    /// Refills a single token bucket to `now`; returns `true` if a depleted bucket gained capacity.
    fn refill_bucket(tb: &mut TokenBucketState, now: SimTimeNs, bps: u64, burst: u64) -> bool {
        if bps == 0 {
            return false;
        }
        let elapsed_ns = now.0.saturating_sub(tb.last_refill_ns);
        if elapsed_ns == 0 {
            return false;
        }
        let was_empty = tb.tokens == 0;
        let num = u128::from(elapsed_ns) * u128::from(bps) + u128::from(tb.remainder_ns_bytes);
        let added = (num / 1_000_000_000u128) as u64;
        let rem = (num % 1_000_000_000u128) as u64;
        tb.tokens = tb.tokens.saturating_add(added).min(burst);
        tb.remainder_ns_bytes = if tb.tokens >= burst { 0 } else { rem };
        tb.last_refill_ns = now.0;
        was_empty && tb.tokens > 0
    }

    /// Promote all in-flight TCP segments, queued FINs, pending connects, and UDP datagrams with
    /// `deliver_at <= now`, refill token buckets, and evaluate TCP keep-alive timers.
    pub fn deliver_ready(&mut self, now: SimTimeNs) -> bool {
        let prev_now = SimTimeNs(self.last_now_ns);
        self.last_now_ns = self.last_now_ns.max(now.0);
        let mut delivered_any = false;
        // Refill link token buckets so depleted links wake cleanly without 1 ns event-loop spins.
        if self.grey_failure.bandwidth_bytes_per_sec > 0 {
            let bps = self.grey_failure.bandwidth_bytes_per_sec;
            let burst = (self.grey_failure.burst_bytes as u64).max(1);
            for tb in self.link_buckets.values_mut() {
                if Self::refill_bucket(tb, now, bps, burst) {
                    delivered_any = true;
                }
            }
        }
        let ids: Vec<SocketId> = self.sockets.keys().copied().collect();
        for id in ids {
            let (dst_owner, peer_opt, connecting_info) = match self.sockets.get(&id) {
                Some(st) => match st.phase {
                    TcpPhase::Connected { peer, .. } => (st.owner, Some(peer), None),
                    TcpPhase::Connecting { remote, .. } => (
                        st.owner,
                        None,
                        Some((remote, st.connect_ready_at, st.options.hop_limit)),
                    ),
                    _ => (st.owner, None, None),
                },
                None => continue,
            };
            if let Some((remote, ready_opt, c_hop_limit)) = connecting_info {
                if let Some(ready_at) = ready_opt
                    && let Some(lid) = self.lookup_bound(&self.listeners, dst_owner, remote)
                    && let Some((l_owner, l_hop_limit)) = self
                        .sockets
                        .get(&lid)
                        .map(|l| (l.owner, l.options.hop_limit))
                    && !self.is_link_blocked(dst_owner, l_owner)
                    && !self.is_link_blocked(l_owner, dst_owner)
                    && !(dst_owner != l_owner && (c_hop_limit <= 1 || l_hop_limit <= 1))
                {
                    let _ = prev_now;
                    let now_ready = now >= ready_at
                        && !self.is_link_clogged(dst_owner, l_owner, now)
                        && !self.is_link_clogged(l_owner, dst_owner, now);
                    if now_ready
                        && let Some(st) = self.sockets.get_mut(&id)
                        && !st.connect_ready_notified
                    {
                        st.connect_ready_notified = true;
                        delivered_any = true;
                    }
                }
                continue;
            }
            let peer_hop_expired = peer_opt
                .and_then(|pid| {
                    self.sockets
                        .get(&pid)
                        .map(|p| (p.owner, p.options.hop_limit))
                })
                .is_some_and(|(src_owner, hop_limit)| src_owner != dst_owner && hop_limit <= 1);
            let fallback_src_owner = self
                .sockets
                .get(&id)
                .and_then(|st| st.pending_rst.map(|(_, src)| src));
            let data_blocked_or_clogged = peer_hop_expired
                || peer_opt
                    .and_then(|pid| self.sockets.get(&pid).map(|p| p.owner))
                    .or(fallback_src_owner)
                    .is_some_and(|src_owner| {
                        self.is_link_blocked(src_owner, dst_owner)
                            || self.is_link_clogged(src_owner, dst_owner, now)
                    });
            let deliverable_rst_at = self
                .sockets
                .get(&id)
                .and_then(|st| st.pending_rst)
                .filter(|&(rst_at, src_owner)| {
                    rst_at <= now
                        && !self.is_link_blocked(src_owner, dst_owner)
                        && !self.is_link_clogged(src_owner, dst_owner, now)
                })
                .map(|(rst_at, _)| rst_at);
            if !data_blocked_or_clogged && let Some(st) = self.sockets.get_mut(&id) {
                while let Some((at, _)) = st.in_flight.front() {
                    let due = match deliverable_rst_at {
                        Some(rst_at) => *at < rst_at,
                        None => *at <= now,
                    };
                    if due {
                        let (_, bytes) = st.in_flight.pop_front().unwrap();
                        if st.phase != TcpPhase::Closed && !st.read_shutdown && !st.peer_reset {
                            st.recv_buf.extend(bytes);
                            st.last_activity_ns = st.last_activity_ns.max(now.0);
                            delivered_any = true;
                        }
                    } else {
                        break;
                    }
                }
            }
            if let Some(rst_at) = deliverable_rst_at {
                // Deliver any FIN strictly before RST, then apply RST and discard later segments.
                let pending_fin = self.sockets.get(&id).and_then(|st| {
                    st.pending_fin.filter(|&(fin_at, _)| {
                        fin_at < rst_at && st.in_flight.front().is_none_or(|(at, _)| *at >= rst_at)
                    })
                });
                if let Some((_, src_owner)) = pending_fin
                    && !peer_hop_expired
                    && !self.is_link_blocked(src_owner, dst_owner)
                    && !self.is_link_clogged(src_owner, dst_owner, now)
                    && let Some(st) = self.sockets.get_mut(&id)
                {
                    st.pending_fin = None;
                    if !st.peer_closed {
                        st.peer_closed = true;
                        st.last_activity_ns = st.last_activity_ns.max(now.0);
                        delivered_any = true;
                    }
                }
                if let Some(st) = self.sockets.get_mut(&id) {
                    st.pending_rst = None;
                    st.pending_fin = None;
                    st.in_flight.clear();
                    if !st.peer_reset {
                        st.peer_reset = true;
                        st.last_activity_ns = st.last_activity_ns.max(now.0);
                        delivered_any = true;
                    }
                }
            } else {
                // Deliver queued FIN once all preceding in-flight bytes are drained and link is open.
                let pending_fin = self.sockets.get(&id).and_then(|st| {
                    if st.in_flight.is_empty() {
                        st.pending_fin
                    } else {
                        None
                    }
                });
                if let Some((fin_at, src_owner)) = pending_fin
                    && fin_at <= now
                    && !peer_hop_expired
                    && !self.is_link_blocked(src_owner, dst_owner)
                    && !self.is_link_clogged(src_owner, dst_owner, now)
                    && let Some(st) = self.sockets.get_mut(&id)
                {
                    st.pending_fin = None;
                    if !st.peer_closed {
                        st.peer_closed = true;
                        st.last_activity_ns = st.last_activity_ns.max(now.0);
                        delivered_any = true;
                    }
                }
            }
        }
        // Drain timed UDP in-flight datagrams into destination recv_queues.
        let udp_ids: Vec<SocketId> = self.udp_sockets.keys().copied().collect();
        for id in udp_ids {
            let Some(dst_owner) = self.udp_sockets.get(&id).map(|u| u.owner) else {
                continue;
            };
            let mut ready: Vec<(SimTimeNs, usize, UdpDatagram)> = Vec::new();
            let mut remaining: Vec<(SimTimeNs, UdpDatagram, NodeId)> = Vec::new();
            let in_flight = match self.udp_sockets.get_mut(&id) {
                Some(st) => std::mem::take(&mut st.in_flight),
                None => continue,
            };
            for (seq, (at, dgram, src_owner)) in in_flight.into_iter().enumerate() {
                if at <= now {
                    if self.is_link_blocked(src_owner, dst_owner) {
                        continue;
                    }
                    if self.is_link_clogged(src_owner, dst_owner, now) {
                        remaining.push((at, dgram, src_owner));
                    } else {
                        ready.push((at, seq, dgram));
                    }
                } else {
                    remaining.push((at, dgram, src_owner));
                }
            }
            ready.sort_by_key(|(at, seq, _)| (*at, *seq));
            if let Some(st) = self.udp_sockets.get_mut(&id) {
                st.in_flight = remaining;
                if let UdpPhase::Bound { remote, .. } = st.phase {
                    for (_, _, dgram) in ready {
                        if remote.is_none() || remote == Some(dgram.remote) {
                            let queued: usize = st.recv_queue.iter().map(|d| d.data.len()).sum();
                            let recv_cap = (st.options.recv_buf_size as usize)
                                .min(self.max_recv_buf_bytes)
                                .max(1);
                            if queued.saturating_add(dgram.data.len()) <= recv_cap {
                                st.recv_queue.push_back(dgram);
                                delivered_any = true;
                            }
                        }
                    }
                }
            }
        }
        if !self.evaluate_keep_alives(now).is_empty() {
            delivered_any = true;
        }
        delivered_any
    }

    /// Expires any clogged links whose `until <= now`, returning the healed `(src, dst)` pairs.
    pub fn expire_clogs(&mut self, now: SimTimeNs) -> Vec<(NodeId, NodeId)> {
        let expired: Vec<(NodeId, NodeId)> = self
            .clogged_links
            .iter()
            .filter(|&(_, &until)| until <= now)
            .map(|(&link, _)| link)
            .collect();
        for link in &expired {
            self.clogged_links.remove(link);
        }
        expired
    }

    /// Returns the earliest timestamp `> now` at which an active link clog expires.
    pub fn next_clog_expiry_ns(&self, now: SimTimeNs) -> Option<u64> {
        self.clogged_links
            .values()
            .filter(|&&until| until > now)
            .map(|until| until.0)
            .min()
    }

    /// Returns the exact earliest timestamp `> now` at which any depleted link token bucket
    /// accumulates at least `min_tokens` bytes of bandwidth capacity (never `now.0 + 1` spin).
    pub fn next_bandwidth_refill_ns_for(&self, now: SimTimeNs, min_tokens: u64) -> Option<u64> {
        let bps = self.grey_failure.bandwidth_bytes_per_sec;
        if bps == 0 || min_tokens == 0 {
            return None;
        }
        let burst = (self.grey_failure.burst_bytes as u64).max(1);
        let target = min_tokens.min(burst);
        self.link_buckets
            .values()
            .filter_map(|tb| {
                let elapsed = now.0.saturating_sub(tb.last_refill_ns);
                let num_at_now =
                    u128::from(elapsed) * u128::from(bps) + u128::from(tb.remainder_ns_bytes);
                let added_at_now = (num_at_now / 1_000_000_000u128) as u64;
                let cur_tokens = tb.tokens.saturating_add(added_at_now).min(burst);
                if cur_tokens >= target {
                    return None;
                }
                let need_tokens = u128::from(target - cur_tokens);
                let rem_at_now = num_at_now % 1_000_000_000u128;
                let deficit_ns_bytes = need_tokens * 1_000_000_000u128 - rem_at_now;
                let dt_ns = deficit_ns_bytes.div_ceil(u128::from(bps));
                let dt_u64 = u64::try_from(dt_ns).unwrap_or(u64::MAX);
                Some(now.0.saturating_add(dt_u64))
            })
            .min()
    }

    /// Returns the exact earliest timestamp `> now` at which any depleted link token bucket refills
    /// at least 1 byte of bandwidth capacity.
    pub fn next_bandwidth_refill_ns(&self, now: SimTimeNs) -> Option<u64> {
        self.next_bandwidth_refill_ns_for(now, 1)
    }

    /// Returns the earliest keep-alive timeout deadline among connected TCP sockets with
    /// `keep_alive_enabled` whose peer is currently unreachable (closed, reset, partitioned, or clogged).
    pub fn next_keep_alive_deadline_ns(&self) -> Option<u64> {
        self.sockets
            .values()
            .filter_map(|st| {
                if !st.options.keep_alive_enabled || st.peer_reset {
                    return None;
                }
                let TcpPhase::Connected { peer, .. } = st.phase else {
                    return None;
                };
                let probe_span = st
                    .options
                    .keep_alive_interval_ns
                    .saturating_mul(u64::from(st.options.keep_alive_count));
                let deadline = st
                    .last_activity_ns
                    .saturating_add(st.options.keep_alive_idle_ns)
                    .saturating_add(probe_span);
                let at = SimTimeNs(deadline);
                let peer_reachable = matches!(
                    self.sockets.get(&peer),
                    Some(p)
                        if matches!(p.phase, TcpPhase::Connected { .. })
                            && !p.peer_reset
                            && !(st.owner != p.owner
                                && (st.options.hop_limit <= 1 || p.options.hop_limit <= 1))
                            && !self.is_link_blocked(st.owner, p.owner)
                            && !self.is_link_blocked(p.owner, st.owner)
                            && !self.is_link_clogged(st.owner, p.owner, at)
                            && !self.is_link_clogged(p.owner, st.owner, at)
                );
                if peer_reachable { None } else { Some(deadline) }
            })
            .min()
    }

    /// Earliest deliverable pending TCP segment, queued FIN, connect handshake, UDP datagram,
    /// or unreachable TCP keep-alive deadline across all sockets.
    pub fn next_delivery_ns(&self) -> Option<u64> {
        let tcp_min = self
            .sockets
            .values()
            .filter_map(|st| {
                let peer_hop_expired = if let TcpPhase::Connected { peer, .. } = st.phase {
                    self.sockets
                        .get(&peer)
                        .is_some_and(|p| p.owner != st.owner && p.options.hop_limit <= 1)
                } else {
                    false
                };
                let data_at = st.in_flight.front().and_then(|(t, _)| {
                    if peer_hop_expired {
                        return None;
                    }
                    if let TcpPhase::Connected { peer, .. } = st.phase
                        && let Some(src_owner) = self
                            .sockets
                            .get(&peer)
                            .map(|p| p.owner)
                            .or_else(|| st.pending_rst.map(|(_, src)| src))
                    {
                        if self.is_link_blocked(src_owner, st.owner) {
                            return None;
                        }
                        if let Some(&clog_until) = self.clogged_links.get(&(src_owner, st.owner)) {
                            return Some(t.0.max(clog_until.0));
                        }
                    }
                    Some(t.0)
                });
                let fin_at = st.pending_fin.and_then(|(t, src_owner)| {
                    if peer_hop_expired || self.is_link_blocked(src_owner, st.owner) {
                        return None;
                    }
                    if let Some(&clog_until) = self.clogged_links.get(&(src_owner, st.owner)) {
                        return Some(t.0.max(clog_until.0));
                    }
                    Some(t.0)
                });
                let rst_at = st.pending_rst.and_then(|(t, src_owner)| {
                    if self.is_link_blocked(src_owner, st.owner) {
                        return None;
                    }
                    if let Some(&clog_until) = self.clogged_links.get(&(src_owner, st.owner)) {
                        return Some(t.0.max(clog_until.0));
                    }
                    Some(t.0)
                });
                let conn_at = if let TcpPhase::Connecting { remote, .. } = st.phase
                    && !st.connect_ready_notified
                    && let Some(ready_at) = st.connect_ready_at
                    && let Some(lid) = self.lookup_bound(&self.listeners, st.owner, remote)
                    && let Some((l_owner, l_hop_limit)) = self
                        .sockets
                        .get(&lid)
                        .map(|l| (l.owner, l.options.hop_limit))
                    && !self.is_link_blocked(st.owner, l_owner)
                    && !self.is_link_blocked(l_owner, st.owner)
                    && !(st.owner != l_owner && (st.options.hop_limit <= 1 || l_hop_limit <= 1))
                {
                    let mut at = ready_at.0;
                    if let Some(&c) = self.clogged_links.get(&(st.owner, l_owner)) {
                        at = at.max(c.0);
                    }
                    if let Some(&c) = self.clogged_links.get(&(l_owner, st.owner)) {
                        at = at.max(c.0);
                    }
                    Some(at.max(self.last_now_ns))
                } else {
                    None
                };
                [data_at, fin_at, rst_at, conn_at]
                    .into_iter()
                    .flatten()
                    .min()
            })
            .min();
        let udp_min = self
            .udp_sockets
            .values()
            .flat_map(|st| {
                st.in_flight.iter().filter_map(move |(t, _, src_owner)| {
                    if self.is_link_blocked(*src_owner, st.owner) {
                        return None;
                    }
                    if let Some(&clog_until) = self.clogged_links.get(&(*src_owner, st.owner)) {
                        return Some(t.0.max(clog_until.0));
                    }
                    Some(t.0)
                })
            })
            .min();
        let ka_min = self.next_keep_alive_deadline_ns();
        [tcp_min, udp_min, ka_min].into_iter().flatten().min()
    }

    /// Returns `true` if any directed link is currently clogged at virtual time `now`.
    pub fn has_active_clogs(&self, now: SimTimeNs) -> bool {
        self.clogged_links.values().any(|&until| now < until)
    }

    /// Unified next virtual wakeup timestamp across packet delivery, FINs, connect handshakes,
    /// keep-alive timeouts, link clog expiries, and bandwidth token-bucket refills.
    pub fn next_wakeup_ns(&self, now: SimTimeNs) -> Option<u64> {
        [
            self.next_delivery_ns(),
            self.next_clog_expiry_ns(now),
            self.next_bandwidth_refill_ns(now),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Isolate or heal a node across all virtual TCP & UDP links.
    pub fn set_node_isolated(&mut self, node: NodeId, isolated: bool) {
        if isolated {
            self.isolated_nodes.insert(node);
        } else {
            self.isolated_nodes.remove(&node);
        }
    }

    /// Partition or heal a directional virtual link `(src -> dst)`.
    /// Delegates to `grey_failure.asymmetric_drop_links` as the single canonical directed-drop set.
    pub fn set_link_partition(&mut self, src: NodeId, dst: NodeId, partitioned: bool) {
        if partitioned {
            self.grey_failure.asymmetric_drop_links.insert((src, dst));
        } else {
            self.grey_failure.asymmetric_drop_links.remove(&(src, dst));
        }
    }

    /// Returns `true` if traffic from `src` to `dst` is currently blackholed or asymmetrically dropped.
    pub fn is_link_blocked(&self, src: NodeId, dst: NodeId) -> bool {
        if src == dst {
            return false;
        }
        self.isolated_nodes.contains(&src)
            || self.isolated_nodes.contains(&dst)
            || self
                .grey_failure
                .asymmetric_drop_links
                .contains(&(src, dst))
    }

    fn node_for_cluster_ip(ip: VirtIp) -> Option<NodeId> {
        match ip {
            VirtIp::V4([10, b1, b2, b3]) => {
                let id = ((u32::from(b1) << 16) | (u32::from(b2) << 8) | u32::from(b3))
                    .checked_sub(1)?;
                Some(NodeId(id))
            }
            VirtIp::V6([0xfd00, 0, 0, 0, 0, 0, 0, host]) => {
                let id = u32::from(host).checked_sub(1)?;
                Some(NodeId(id))
            }
            _ => None,
        }
    }

    /// Checks whether binding `(owner, addr)` conflicts with any live socket in `bound`.
    /// Under `loopback_isolated`, loopback and wildcard binds are scoped per-node.
    fn addr_conflicts(
        &self,
        bound: &BTreeMap<(NodeId, VirtAddr), SocketId>,
        owner: NodeId,
        addr: VirtAddr,
    ) -> bool {
        bound.keys().any(|&(existing_node, existing)| {
            if existing.port != addr.port || existing.ip.is_v6() != addr.ip.is_v6() {
                return false;
            }
            if existing_node == owner {
                existing.ip == addr.ip || existing.ip.is_unspecified() || addr.ip.is_unspecified()
            } else if self.loopback_isolated {
                !addr.ip.is_loopback()
                    && !addr.ip.is_unspecified()
                    && !existing.ip.is_loopback()
                    && !existing.ip.is_unspecified()
                    && existing.ip == addr.ip
            } else {
                existing.ip == addr.ip || existing.ip.is_unspecified() || addr.ip.is_unspecified()
            }
        })
    }

    /// Resolves a bound TCP listener or UDP socket for traffic from `src_owner` to `dst`.
    /// Under `loopback_isolated`, loopback traffic never crosses nodes and wildcards stay node-scoped.
    fn lookup_bound(
        &self,
        map: &BTreeMap<(NodeId, VirtAddr), SocketId>,
        src_owner: NodeId,
        dst: VirtAddr,
    ) -> Option<SocketId> {
        let wildcard = VirtAddr {
            ip: VirtIp::unspecified(dst.ip.is_v6()),
            port: dst.port,
        };
        if self.loopback_isolated && (dst.ip.is_loopback() || dst.ip.is_unspecified()) {
            return map
                .get(&(src_owner, dst))
                .or_else(|| map.get(&(src_owner, wildcard)))
                .copied();
        }
        if let Some(target_node) = Self::node_for_cluster_ip(dst.ip) {
            if let Some(&id) = map.get(&(target_node, dst)) {
                return Some(id);
            }
            if let Some(&id) = map.get(&(target_node, wildcard)) {
                return Some(id);
            }
            if self.loopback_isolated {
                return None;
            }
        }
        if let Some(&id) = map.get(&(src_owner, dst)) {
            return Some(id);
        }
        if self.loopback_isolated {
            return None;
        }
        if let Some((&_, &id)) = map.iter().find(|&(&(_, a), _)| a == dst) {
            return Some(id);
        }
        map.get(&(src_owner, wildcard)).copied().or_else(|| {
            map.iter()
                .find(|&(&(_, a), _)| a == wildcard)
                .map(|(_, &id)| id)
        })
    }

    fn alloc_ephemeral_addr(
        &mut self,
        owner: NodeId,
        ip: VirtIp,
        is_udp: bool,
    ) -> Result<VirtAddr, SocketErr> {
        for _ in 0..16_384 {
            let port = self.next_ephemeral_port;
            self.next_ephemeral_port = if port == u16::MAX { 49152 } else { port + 1 };
            let addr = VirtAddr { ip, port };
            let used = if is_udp {
                self.addr_conflicts(&self.udp_bound, owner, addr)
            } else {
                self.addr_conflicts(&self.bound_addrs, owner, addr)
            };
            if !used {
                return Ok(addr);
            }
        }
        Err(SocketErr::AddressInUse)
    }

    // ========================================================================
    // TCP Sockets
    // ========================================================================

    /// Allocates a new unbound IPv4 TCP socket owned by `owner`.
    pub fn create_tcp(&mut self, owner: NodeId) -> SocketId {
        self.create_tcp_with_family(owner, false)
    }

    /// Allocates a new unbound IPv4 or IPv6 TCP socket owned by `owner`.
    pub fn create_tcp_with_family(&mut self, owner: NodeId, is_v6: bool) -> SocketId {
        let id = SocketId(self.next_id);
        self.next_id += 1;
        self.sockets.insert(
            id,
            TcpSocketState {
                owner,
                is_v6,
                phase: TcpPhase::Unbound,
                accept_queue: VecDeque::new(),
                recv_buf: VecDeque::new(),
                in_flight: VecDeque::new(),
                read_shutdown: false,
                write_shutdown: false,
                peer_closed: false,
                peer_reset: false,
                last_activity_ns: self.last_now_ns,
                pending_fin: None,
                pending_rst: None,
                connect_ready_at: None,
                connect_ready_notified: false,
                ever_connected: false,
                in_accept_queue: false,
                options: TcpSocketOptions::default(),
            },
        );
        id
    }

    /// Returns `true` if `id` is a TCP socket in `Listening` state.
    pub fn is_listening(&self, id: SocketId) -> bool {
        self.sockets
            .get(&id)
            .is_some_and(|st| matches!(st.phase, TcpPhase::Listening { .. }))
    }

    /// Returns `Some(true)` if TCP socket `id` uses IPv6, `Some(false)` for IPv4, or `None` if unknown.
    pub fn tcp_is_v6(&self, id: SocketId) -> Option<bool> {
        self.sockets.get(&id).map(|st| st.is_v6)
    }

    /// Begins the WASI two-phase TCP bind onto `addr`.
    pub fn start_bind(&mut self, id: SocketId, addr: VirtAddr) -> Result<(), SocketErr> {
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if st.phase != TcpPhase::Unbound {
            return Err(SocketErr::InvalidState);
        }
        if addr.ip.is_v6() != st.is_v6 {
            return Err(SocketErr::InvalidArgument);
        }
        st.phase = TcpPhase::Binding { local: addr };
        Ok(())
    }

    /// Completes TCP bind, allocating an ephemeral port when `port == 0`.
    pub fn finish_bind(&mut self, id: SocketId) -> Result<VirtAddr, SocketErr> {
        let (owner, req_addr) = {
            let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
            match st.phase {
                TcpPhase::Binding { local } => (st.owner, local),
                _ => return Err(SocketErr::InvalidState),
            }
        };
        let resolved = if req_addr.port == 0 {
            match self.alloc_ephemeral_addr(owner, req_addr.ip, false) {
                Ok(addr) => addr,
                Err(e) => {
                    if let Some(st) = self.sockets.get_mut(&id) {
                        st.phase = TcpPhase::Unbound;
                    }
                    return Err(e);
                }
            }
        } else {
            if self.addr_conflicts(&self.bound_addrs, owner, req_addr) {
                if let Some(st) = self.sockets.get_mut(&id) {
                    st.phase = TcpPhase::Unbound;
                }
                return Err(SocketErr::AddressInUse);
            }
            req_addr
        };
        self.bound_addrs.insert((owner, resolved), id);
        if let Some(st) = self.sockets.get_mut(&id) {
            st.phase = TcpPhase::Bound { local: resolved };
        }
        Ok(resolved)
    }

    /// Begins the WASI two-phase TCP listen with the requested `backlog`.
    pub fn start_listen(&mut self, id: SocketId, backlog: usize) -> Result<(), SocketErr> {
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        let local = match st.phase {
            TcpPhase::Bound { local } => local,
            _ => return Err(SocketErr::InvalidState),
        };
        let capped_backlog = backlog.clamp(1, 4096);
        st.options.listen_backlog_size = capped_backlog as u64;
        st.phase = TcpPhase::ListenPending {
            local,
            backlog: capped_backlog,
        };
        Ok(())
    }

    /// Transitions a bound TCP socket into the `Listening` state.
    pub fn finish_listen(&mut self, id: SocketId) -> Result<(), SocketErr> {
        let (owner, local, backlog) = {
            let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
            match st.phase {
                TcpPhase::ListenPending { local, backlog } => (st.owner, local, backlog),
                _ => return Err(SocketErr::InvalidState),
            }
        };
        self.listeners.insert((owner, local), id);
        if let Some(st) = self.sockets.get_mut(&id) {
            st.phase = TcpPhase::Listening { local, backlog };
        }
        Ok(())
    }

    /// Begins the WASI two-phase TCP connect to `remote` at the hub's current virtual time.
    pub fn start_connect(&mut self, id: SocketId, remote: VirtAddr) -> Result<(), SocketErr> {
        self.start_connect_at(id, remote, SimTimeNs(self.last_now_ns))
    }

    /// Begins the WASI two-phase TCP connect to `remote` at virtual time `now`, scheduling
    /// cross-node SYN/SYN-ACK RTT latency and respecting active link clogs.
    pub fn start_connect_at(
        &mut self,
        id: SocketId,
        remote: VirtAddr,
        now: SimTimeNs,
    ) -> Result<(), SocketErr> {
        self.last_now_ns = self.last_now_ns.max(now.0);
        let (owner, is_v6, phase) = {
            let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
            if remote.ip.is_v6() != st.is_v6 {
                return Err(SocketErr::InvalidArgument);
            }
            (st.owner, st.is_v6, st.phase.clone())
        };
        let local = match phase {
            TcpPhase::Unbound => {
                let src_ip = if self.loopback_isolated && !remote.ip.is_loopback() {
                    if is_v6 {
                        VirtIp::node_cluster_ipv6(owner)
                    } else {
                        VirtIp::node_cluster_ipv4(owner)
                    }
                } else {
                    VirtIp::loopback(is_v6)
                };
                let addr = self.alloc_ephemeral_addr(owner, src_ip, false)?;
                self.bound_addrs.insert((owner, addr), id);
                addr
            }
            TcpPhase::Bound { local } => local,
            _ => return Err(SocketErr::InvalidState),
        };
        // Cross-node TCP handshake takes 1 RTT (SYN + SYN-ACK) plus any active link clog.
        let ready_at = if let Some(lid) = self.lookup_bound(&self.listeners, owner, remote)
            && let Some(l_owner) = self.sockets.get(&lid).map(|l| l.owner)
            && l_owner != owner
        {
            let mut syn_at = now.saturating_add(self.default_delay_ns);
            if let Some(&c) = self.clogged_links.get(&(owner, l_owner))
                && c > syn_at
            {
                syn_at = c;
            }
            let mut syn_ack_at = syn_at.saturating_add(self.default_delay_ns);
            if let Some(&c) = self.clogged_links.get(&(l_owner, owner))
                && c > syn_ack_at
            {
                syn_ack_at = c;
            }
            syn_ack_at
        } else {
            now
        };
        if let Some(st) = self.sockets.get_mut(&id) {
            st.phase = TcpPhase::Connecting { local, remote };
            st.connect_ready_at = Some(ready_at);
            st.connect_ready_notified = false;
        }
        Ok(())
    }

    /// Completes TCP connect at the hub's current virtual time, enforcing family match,
    /// listener backlog, partitions, clogs, and RTT handshake latency.
    pub fn finish_connect(&mut self, id: SocketId) -> Result<(VirtAddr, VirtAddr), SocketErr> {
        self.finish_connect_at(id, SimTimeNs(self.last_now_ns))
    }

    /// Completes TCP connect at virtual time `now`, returning `WouldBlock` while RTT latency
    /// or a directional link clog is still in progress.
    pub fn finish_connect_at(
        &mut self,
        id: SocketId,
        now: SimTimeNs,
    ) -> Result<(VirtAddr, VirtAddr), SocketErr> {
        self.last_now_ns = self.last_now_ns.max(now.0);
        let (client_owner, client_hop_limit, local, remote, ready_at) = {
            let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
            match st.phase {
                TcpPhase::Connecting { local, remote } => (
                    st.owner,
                    st.options.hop_limit,
                    local,
                    remote,
                    st.connect_ready_at,
                ),
                _ => return Err(SocketErr::InvalidState),
            }
        };
        let listener_opt = self.lookup_bound(&self.listeners, client_owner, remote);
        let Some(listener_id) = listener_opt else {
            if let Some(st) = self.sockets.get_mut(&id) {
                st.phase = TcpPhase::Bound { local };
                st.connect_ready_at = None;
                st.connect_ready_notified = false;
            }
            return Err(SocketErr::ConnectionRefused);
        };
        let (listener_owner, listener_hop_limit) = {
            let lst = self
                .sockets
                .get(&listener_id)
                .ok_or(SocketErr::ConnectionRefused)?;
            (lst.owner, lst.options.hop_limit)
        };
        if self.is_link_blocked(client_owner, listener_owner)
            || self.is_link_blocked(listener_owner, client_owner)
            || (client_owner != listener_owner
                && (client_hop_limit <= 1 || listener_hop_limit <= 1))
        {
            return Err(SocketErr::WouldBlock);
        }
        if self.is_link_clogged(client_owner, listener_owner, now)
            || self.is_link_clogged(listener_owner, client_owner, now)
            || ready_at.is_some_and(|ready| now < ready)
        {
            return Err(SocketErr::WouldBlock);
        }
        let (listener_opts, backlog_full) = {
            let lst = self
                .sockets
                .get(&listener_id)
                .ok_or(SocketErr::ConnectionRefused)?;
            let backlog = match lst.phase {
                TcpPhase::Listening { backlog, .. } => backlog.max(1),
                _ => 128,
            };
            (lst.options, lst.accept_queue.len() >= backlog)
        };
        if backlog_full {
            if let Some(st) = self.sockets.get_mut(&id) {
                st.phase = TcpPhase::Bound { local };
                st.connect_ready_at = None;
            }
            return Err(SocketErr::ConnectionRefused);
        }
        let server_sock = self.create_tcp_with_family(listener_owner, remote.ip.is_v6());
        if let Some(srv) = self.sockets.get_mut(&server_sock) {
            srv.phase = TcpPhase::Connected {
                local: remote,
                remote: local,
                peer: id,
            };
            srv.last_activity_ns = now.0;
            srv.ever_connected = true;
            srv.in_accept_queue = true;
            srv.options = listener_opts;
        }
        if let Some(cli) = self.sockets.get_mut(&id) {
            cli.phase = TcpPhase::Connected {
                local,
                remote,
                peer: server_sock,
            };
            cli.connect_ready_at = None;
            cli.connect_ready_notified = false;
            cli.last_activity_ns = now.0;
            cli.ever_connected = true;
        }
        if let Some(lst) = self.sockets.get_mut(&listener_id) {
            lst.accept_queue.push_back(server_sock);
        }
        Ok((local, remote))
    }

    /// Accepts the next queued incoming connection, inheriting listener socket options.
    pub fn accept(&mut self, listener_id: SocketId) -> Result<SocketId, SocketErr> {
        let accepted = {
            let st = self
                .sockets
                .get_mut(&listener_id)
                .ok_or(SocketErr::NotFound)?;
            if !matches!(st.phase, TcpPhase::Listening { .. }) {
                return Err(SocketErr::InvalidState);
            }
            st.accept_queue.pop_front().ok_or(SocketErr::WouldBlock)?
        };
        if let Some(srv) = self.sockets.get_mut(&accepted) {
            srv.in_accept_queue = false;
        }
        Ok(accepted)
    }

    /// Returns remaining writable byte capacity on connected TCP socket `id`
    /// (`Ok(0)` when the link is blocked or the peer receive buffer is full).
    pub fn tcp_send_avail(&self, id: SocketId) -> Result<usize, SocketErr> {
        self.tcp_send_avail_at(id, SimTimeNs(self.last_now_ns))
    }

    /// Returns remaining writable byte capacity on connected TCP socket `id` at virtual time `now`,
    /// accounting for peer receive buffer occupancy, blocked/clogged links, and token-bucket bandwidth.
    pub fn tcp_send_avail_at(&self, id: SocketId, now: SimTimeNs) -> Result<usize, SocketErr> {
        let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
        let peer = match st.phase {
            TcpPhase::Connected { peer, .. } => peer,
            TcpPhase::Closed => return Err(SocketErr::Closed),
            _ => return Err(SocketErr::InvalidState),
        };
        if st.peer_reset {
            return Err(SocketErr::ConnectionReset);
        }
        if st.write_shutdown {
            return Err(SocketErr::Closed);
        }
        let peer_st = self.sockets.get(&peer).ok_or(SocketErr::ConnectionReset)?;
        if peer_st.read_shutdown || peer_st.phase == TcpPhase::Closed {
            return Err(SocketErr::ConnectionReset);
        }
        let inflight_bytes: usize = peer_st.in_flight.iter().map(|(_, b)| b.len()).sum();
        let cap = (peer_st.options.recv_buf_size as usize)
            .min(st.options.send_buf_size as usize)
            .min(self.max_recv_buf_bytes)
            .max(1);
        let mut avail = cap.saturating_sub(peer_st.recv_buf.len() + inflight_bytes);
        if st.owner != peer_st.owner && self.grey_failure.bandwidth_bytes_per_sec > 0 {
            let burst = (self.grey_failure.burst_bytes as u64).max(1);
            let tokens = match self.link_buckets.get(&(st.owner, peer_st.owner)) {
                None => burst,
                Some(tb) => {
                    let elapsed_ns = now.0.saturating_sub(tb.last_refill_ns);
                    let added = if elapsed_ns > 0 {
                        ((u128::from(elapsed_ns)
                            * u128::from(self.grey_failure.bandwidth_bytes_per_sec)
                            + u128::from(tb.remainder_ns_bytes))
                            / 1_000_000_000u128) as u64
                    } else {
                        0
                    };
                    tb.tokens.saturating_add(added).min(burst)
                }
            };
            avail = avail.min(tokens as usize);
        }
        Ok(avail)
    }

    /// Enqueues `data` on a connected TCP stream at the hub's current virtual time.
    pub fn send(&mut self, id: SocketId, data: &[u8]) -> Result<usize, SocketErr> {
        self.send_at(id, data, SimTimeNs(self.last_now_ns))
    }

    /// Enqueues `data` on a connected TCP stream at virtual time `now`, respecting backpressure.
    pub fn send_at(
        &mut self,
        id: SocketId,
        data: &[u8],
        now: SimTimeNs,
    ) -> Result<usize, SocketErr> {
        self.last_now_ns = self.last_now_ns.max(now.0);
        let (src_owner, peer, write_shutdown, peer_reset, send_buf_size, src_hop_limit) = {
            let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
            match st.phase {
                TcpPhase::Connected { peer, .. } => (
                    st.owner,
                    peer,
                    st.write_shutdown,
                    st.peer_reset,
                    st.options.send_buf_size,
                    st.options.hop_limit,
                ),
                _ => return Err(SocketErr::InvalidState),
            }
        };
        if peer_reset {
            return Err(SocketErr::ConnectionReset);
        }
        if write_shutdown {
            return Err(SocketErr::Closed);
        }
        let (dst_owner, avail) = {
            let peer_st = self.sockets.get(&peer).ok_or(SocketErr::ConnectionReset)?;
            if peer_st.read_shutdown || peer_st.phase == TcpPhase::Closed {
                return Err(SocketErr::ConnectionReset);
            }
            if data.is_empty() {
                return Ok(0);
            }
            let inflight_bytes: usize = peer_st.in_flight.iter().map(|(_, b)| b.len()).sum();
            let cap = (peer_st.options.recv_buf_size as usize)
                .min(send_buf_size as usize)
                .min(self.max_recv_buf_bytes)
                .max(1);
            let avail = cap.saturating_sub(peer_st.recv_buf.len() + inflight_bytes);
            (peer_st.owner, avail)
        };
        if avail == 0 {
            return Err(SocketErr::WouldBlock);
        }
        let delivery_held = self.is_link_blocked(src_owner, dst_owner)
            || (src_owner != dst_owner && src_hop_limit <= 1);
        if !delivery_held
            && src_owner != dst_owner
            && self.tcp_pathology.rst_prob_ppm > 0
            && self
                .pathology_rng
                .chance_ppm(self.tcp_pathology.rst_prob_ppm)
        {
            if let Some(st) = self.sockets.get_mut(&id) {
                st.peer_reset = true;
            }
            if let Some(pst) = self.sockets.get_mut(&peer) {
                pst.peer_reset = true;
            }
            return Err(SocketErr::ConnectionReset);
        }
        let mut delay_ns = self.default_delay_ns;
        let mut to_write = data.len().min(avail);
        if src_owner != dst_owner {
            if !delivery_held {
                if self.tcp_pathology.max_jitter_ns > 0 {
                    let jitter = self
                        .pathology_rng
                        .gen_range_u64(0, self.tcp_pathology.max_jitter_ns);
                    delay_ns = delay_ns.saturating_add(jitter);
                }
                // HotOS '17 Pareto heavy-tail latency: bit-exact fixed-point integer math (zero libm).
                if self.grey_failure.pareto_scale_ns > 0 && self.grey_failure.pareto_max_ns > 0 {
                    let u_bits = self.pathology_rng.next_u64() | 1;
                    let tail = sample_pareto_tail_ns(
                        u_bits,
                        self.grey_failure.pareto_scale_ns,
                        self.grey_failure.pareto_alpha_x100,
                        self.grey_failure.pareto_max_ns,
                    );
                    delay_ns = delay_ns.saturating_add(tail);
                }
            }
            // Per-link token-bucket bandwidth congestion limiting (always charged so partitioned
            // writes cannot bypass link bandwidth limits upon healing).
            if self.grey_failure.bandwidth_bytes_per_sec > 0 {
                let burst = (self.grey_failure.burst_bytes as u64).max(1);
                let bucket =
                    self.link_buckets
                        .entry((src_owner, dst_owner))
                        .or_insert(TokenBucketState {
                            tokens: burst,
                            last_refill_ns: now.0,
                            remainder_ns_bytes: 0,
                        });
                Self::refill_bucket(
                    bucket,
                    now,
                    self.grey_failure.bandwidth_bytes_per_sec,
                    burst,
                );
                if bucket.tokens == 0 {
                    return Err(SocketErr::WouldBlock);
                }
                let allowed = (bucket.tokens as usize).min(to_write);
                bucket.tokens = bucket.tokens.saturating_sub(allowed as u64);
                to_write = allowed;
            }
            if !delivery_held
                && self.tcp_pathology.clog_prob_ppm > 0
                && self.tcp_pathology.clog_duration_ns > 0
                && self
                    .pathology_rng
                    .chance_ppm(self.tcp_pathology.clog_prob_ppm)
            {
                let clog_until = now.saturating_add(self.tcp_pathology.clog_duration_ns);
                self.clog_link(src_owner, dst_owner, clog_until);
            }
        }
        let mut deliver_at = now.saturating_add(delay_ns);
        if let Some(&clog_until) = self.clogged_links.get(&(src_owner, dst_owner))
            && clog_until > deliver_at
        {
            deliver_at = clog_until;
        }

        let peer_st = self
            .sockets
            .get_mut(&peer)
            .ok_or(SocketErr::ConnectionReset)?;
        // Strictly preserve TCP in-order byte-stream monotonicity: a later segment can
        // never overtake an earlier in-flight segment on the same TCP connection.
        if let Some((last_at, _)) = peer_st.in_flight.back()
            && deliver_at < *last_at
        {
            deliver_at = *last_at;
        }
        if !delivery_held && deliver_at <= now && peer_st.in_flight.is_empty() {
            peer_st.recv_buf.extend(&data[..to_write]);
            peer_st.last_activity_ns = peer_st.last_activity_ns.max(now.0);
        } else {
            peer_st
                .in_flight
                .push_back((deliver_at, data[..to_write].to_vec()));
        }
        if let Some(st) = self.sockets.get_mut(&id) {
            st.last_activity_ns = st.last_activity_ns.max(now.0);
        }
        Ok(to_write)
    }

    /// Drains up to `max_len` bytes from a TCP socket's receive buffer (`Ok(vec![])` on EOF).
    pub fn recv(&mut self, id: SocketId, max_len: usize) -> Result<Vec<u8>, SocketErr> {
        let slow_loris = {
            let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
            if let TcpPhase::Connected { peer, .. } = st.phase
                && let Some(peer_st) = self.sockets.get(&peer)
            {
                self.grey_failure
                    .slow_loris_links
                    .contains(&(peer_st.owner, st.owner))
            } else {
                false
            }
        };
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::Closed);
        }
        if !matches!(st.phase, TcpPhase::Connected { .. }) {
            return Err(SocketErr::InvalidState);
        }
        let mut capped_max = match self.tcp_pathology.max_read_chunk_bytes {
            Some(cap) if cap > 0 => max_len.min(cap),
            _ => max_len,
        };
        if slow_loris {
            capped_max = capped_max.min(1);
        }
        if !st.recv_buf.is_empty() {
            let take = capped_max.min(st.recv_buf.len());
            let out: Vec<u8> = st.recv_buf.drain(..take).collect();
            return Ok(out);
        }
        if st.peer_reset {
            return Err(SocketErr::ConnectionReset);
        }
        if st.read_shutdown || (st.peer_closed && st.in_flight.is_empty()) {
            return Ok(Vec::new()); // clean EOF only after all in-flight segments are delivered
        }
        Err(SocketErr::WouldBlock)
    }

    /// Enqueues a TCP FIN from `src_owner` to `peer`, respecting partitions, clogs, and FIFO order.
    fn queue_fin(&mut self, src_owner: NodeId, peer: SocketId, now: SimTimeNs) {
        let Some((dst_owner, already_closed, last_inflight_at, inflight_empty)) =
            self.sockets.get(&peer).map(|p| {
                (
                    p.owner,
                    p.peer_closed,
                    p.in_flight.back().map(|(at, _)| *at),
                    p.in_flight.is_empty(),
                )
            })
        else {
            return;
        };
        if already_closed {
            return;
        }
        let delay_ns = if src_owner == dst_owner {
            0
        } else {
            self.default_delay_ns
        };
        let mut deliver_at = now.saturating_add(delay_ns);
        if let Some(&clog_until) = self.clogged_links.get(&(src_owner, dst_owner))
            && clog_until > deliver_at
        {
            deliver_at = clog_until;
        }
        if let Some(last_at) = last_inflight_at
            && deliver_at < last_at
        {
            deliver_at = last_at;
        }
        let blocked = self.is_link_blocked(src_owner, dst_owner);
        let clogged = self.is_link_clogged(src_owner, dst_owner, now);
        if let Some(peer_st) = self.sockets.get_mut(&peer) {
            if !blocked && !clogged && deliver_at <= now && inflight_empty {
                peer_st.peer_closed = true;
                peer_st.pending_fin = None;
            } else {
                peer_st.pending_fin = Some((deliver_at, src_owner));
            }
        }
    }

    /// Enqueues a TCP RST from `src_owner` to `peer`, respecting partitions, clogs, and latency.
    fn queue_rst(&mut self, src_owner: NodeId, peer: SocketId, now: SimTimeNs) {
        let Some((dst_owner, already_reset)) =
            self.sockets.get(&peer).map(|p| (p.owner, p.peer_reset))
        else {
            return;
        };
        if already_reset {
            return;
        }
        let delay_ns = if src_owner == dst_owner {
            0
        } else {
            self.default_delay_ns
        };
        let mut deliver_at = now.saturating_add(delay_ns);
        if let Some(&clog_until) = self.clogged_links.get(&(src_owner, dst_owner))
            && clog_until > deliver_at
        {
            deliver_at = clog_until;
        }
        let blocked = self.is_link_blocked(src_owner, dst_owner);
        let clogged = self.is_link_clogged(src_owner, dst_owner, now);
        if let Some(peer_st) = self.sockets.get_mut(&peer) {
            if !blocked && !clogged && deliver_at <= now {
                peer_st.peer_reset = true;
                peer_st.in_flight.clear();
                peer_st.pending_fin = None;
                peer_st.pending_rst = None;
            } else {
                peer_st.pending_rst = Some((deliver_at, src_owner));
            }
        }
    }

    /// Half-closes the read and/or write direction of a TCP socket at the hub's current virtual time.
    pub fn shutdown(&mut self, id: SocketId, read: bool, write: bool) -> Result<(), SocketErr> {
        self.shutdown_at(id, read, write, SimTimeNs(self.last_now_ns))
    }

    /// Half-closes the read and/or write direction of a TCP socket at `now`, queuing FIN after
    /// in-flight bytes and respecting active partitions and link clogs.
    pub fn shutdown_at(
        &mut self,
        id: SocketId,
        read: bool,
        write: bool,
        now: SimTimeNs,
    ) -> Result<(), SocketErr> {
        self.last_now_ns = self.last_now_ns.max(now.0);
        let (src_owner, peer) = {
            let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
            let peer = match st.phase {
                TcpPhase::Connected { peer, .. } => Some(peer),
                _ => return Err(SocketErr::InvalidState),
            };
            if read {
                st.read_shutdown = true;
            }
            if write {
                st.write_shutdown = true;
            }
            (st.owner, peer)
        };
        if write && let Some(p) = peer {
            self.queue_fin(src_owner, p, now);
        }
        Ok(())
    }

    /// Closes a TCP socket at the hub's current virtual time, releasing its bound port and
    /// queuing FIN/RST to its peer.
    pub fn close(&mut self, id: SocketId) {
        self.close_at(id, SimTimeNs(self.last_now_ns));
    }

    /// Closes a TCP socket at virtual time `now`, releasing its bound port and queuing FIN
    /// respecting active partitions and link clogs.
    pub fn close_at(&mut self, id: SocketId, now: SimTimeNs) {
        self.last_now_ns = self.last_now_ns.max(now.0);
        let Some(st) = self.sockets.get_mut(&id) else {
            return;
        };
        let owner = st.owner;
        let had_unread_data = !st.recv_buf.is_empty();
        st.connect_ready_at = None;
        st.pending_fin = None;
        st.pending_rst = None;
        st.recv_buf.clear();
        st.in_flight.clear();
        let old_phase = std::mem::replace(&mut st.phase, TcpPhase::Closed);
        let orphaned: Vec<SocketId> = st.accept_queue.drain(..).collect();
        match old_phase {
            TcpPhase::Bound { local }
            | TcpPhase::ListenPending { local, .. }
            | TcpPhase::Connecting { local, .. } => {
                if self.bound_addrs.get(&(owner, local)) == Some(&id) {
                    self.bound_addrs.remove(&(owner, local));
                }
            }
            TcpPhase::Listening { local, .. } => {
                if self.listeners.get(&(owner, local)) == Some(&id) {
                    self.listeners.remove(&(owner, local));
                }
                if self.bound_addrs.get(&(owner, local)) == Some(&id) {
                    self.bound_addrs.remove(&(owner, local));
                }
                let mut rst_peers: Vec<(NodeId, SocketId)> = Vec::new();
                for srv_id in orphaned {
                    if let Some(srv) = self.sockets.get_mut(&srv_id) {
                        let srv_owner = srv.owner;
                        srv.recv_buf.clear();
                        srv.in_flight.clear();
                        srv.pending_fin = None;
                        srv.pending_rst = None;
                        let p = std::mem::replace(&mut srv.phase, TcpPhase::Closed);
                        if let TcpPhase::Connected { peer, .. } = p {
                            rst_peers.push((srv_owner, peer));
                        }
                    }
                }
                for (srv_owner, peer) in rst_peers {
                    self.queue_rst(srv_owner, peer, now);
                }
            }
            TcpPhase::Connected { local, peer, .. } => {
                if self.bound_addrs.get(&(owner, local)) == Some(&id) {
                    self.bound_addrs.remove(&(owner, local));
                }
                if had_unread_data {
                    // RFC 1122 §4.2.2.13: closing with unread receive data sends RST rather than FIN.
                    self.queue_rst(owner, peer, now);
                } else {
                    self.queue_fin(owner, peer, now);
                }
            }
            TcpPhase::Unbound | TcpPhase::Binding { .. } | TcpPhase::Closed => {}
        }
    }

    /// Returns `true` if `id` has a pending async transition, accept, readable data, or EOF ready.
    pub fn is_ready(&self, id: SocketId) -> bool {
        if let Some(st) = self.sockets.get(&id) {
            return match st.phase {
                TcpPhase::Binding { .. } | TcpPhase::ListenPending { .. } | TcpPhase::Closed => {
                    true
                }
                TcpPhase::Connecting { remote, .. } => {
                    let now = SimTimeNs(self.last_now_ns);
                    let Some(lid) = self.lookup_bound(&self.listeners, st.owner, remote) else {
                        return true;
                    };
                    let Some((l_owner, l_hop)) = self
                        .sockets
                        .get(&lid)
                        .map(|l| (l.owner, l.options.hop_limit))
                    else {
                        return true;
                    };
                    if self.is_link_blocked(st.owner, l_owner)
                        || self.is_link_blocked(l_owner, st.owner)
                        || (st.owner != l_owner && (st.options.hop_limit <= 1 || l_hop <= 1))
                    {
                        return false;
                    }
                    st.connect_ready_at.is_none_or(|ready| now >= ready)
                        && !self.is_link_clogged(st.owner, l_owner, now)
                        && !self.is_link_clogged(l_owner, st.owner, now)
                }
                TcpPhase::Listening { .. } => !st.accept_queue.is_empty(),
                TcpPhase::Connected { .. } => {
                    !st.recv_buf.is_empty()
                        || (st.peer_closed && st.in_flight.is_empty())
                        || st.peer_reset
                        || st.read_shutdown
                }
                TcpPhase::Unbound | TcpPhase::Bound { .. } => false,
            };
        }
        if let Some(st) = self.udp_sockets.get(&id) {
            return match st.phase {
                UdpPhase::Binding { .. } | UdpPhase::Closed => true,
                UdpPhase::Bound { .. } => !st.recv_queue.is_empty(),
                UdpPhase::Unbound => false,
            };
        }
        true
    }

    /// Returns the bound local address of TCP socket `id`.
    pub fn local_addr(&self, id: SocketId) -> Result<VirtAddr, SocketErr> {
        let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
        match st.phase {
            TcpPhase::Bound { local }
            | TcpPhase::ListenPending { local, .. }
            | TcpPhase::Listening { local, .. }
            | TcpPhase::Connecting { local, .. }
            | TcpPhase::Connected { local, .. } => Ok(local),
            _ => Err(SocketErr::InvalidState),
        }
    }

    /// Returns the connected remote peer address of TCP socket `id`.
    pub fn remote_addr(&self, id: SocketId) -> Result<VirtAddr, SocketErr> {
        let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
        match st.phase {
            TcpPhase::Connected { remote, .. } => Ok(remote),
            _ => Err(SocketErr::InvalidState),
        }
    }

    // ========================================================================
    // UDP Sockets
    // ========================================================================

    /// Allocates a new unbound IPv4 UDP socket owned by `owner`.
    pub fn create_udp(&mut self, owner: NodeId) -> SocketId {
        self.create_udp_with_family(owner, false)
    }

    /// Allocates a new unbound UDP socket for the requested IP address family.
    pub fn create_udp_with_family(&mut self, owner: NodeId, is_v6: bool) -> SocketId {
        let id = SocketId(self.next_id);
        self.next_id += 1;
        self.udp_sockets.insert(
            id,
            UdpSocketState {
                owner,
                is_v6,
                phase: UdpPhase::Unbound,
                recv_queue: VecDeque::new(),
                in_flight: Vec::new(),
                options: UdpSocketOptions::default(),
            },
        );
        id
    }

    /// Returns `Some(true)` if UDP socket `id` uses IPv6, `Some(false)` for IPv4, or `None` if unknown.
    pub fn udp_is_v6(&self, id: SocketId) -> Option<bool> {
        self.udp_sockets.get(&id).map(|st| st.is_v6)
    }

    /// Begins an async WASI UDP bind on `addr`.
    pub fn udp_start_bind(&mut self, id: SocketId, addr: VirtAddr) -> Result<(), SocketErr> {
        let st = self.udp_sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if st.phase != UdpPhase::Unbound {
            return Err(SocketErr::InvalidState);
        }
        if addr.ip.is_v6() != st.is_v6 {
            return Err(SocketErr::InvalidArgument);
        }
        st.phase = UdpPhase::Binding { local: addr };
        Ok(())
    }

    /// Completes a pending UDP bind, assigning an ephemeral port if port `0` was requested.
    pub fn udp_finish_bind(&mut self, id: SocketId) -> Result<VirtAddr, SocketErr> {
        let (owner, req_addr) = {
            let st = self.udp_sockets.get(&id).ok_or(SocketErr::NotFound)?;
            match st.phase {
                UdpPhase::Binding { local } => (st.owner, local),
                _ => return Err(SocketErr::InvalidState),
            }
        };
        let resolved = if req_addr.port == 0 {
            match self.alloc_ephemeral_addr(owner, req_addr.ip, true) {
                Ok(addr) => addr,
                Err(e) => {
                    if let Some(st) = self.udp_sockets.get_mut(&id) {
                        st.phase = UdpPhase::Unbound;
                    }
                    return Err(e);
                }
            }
        } else {
            if self.addr_conflicts(&self.udp_bound, owner, req_addr) {
                if let Some(st) = self.udp_sockets.get_mut(&id) {
                    st.phase = UdpPhase::Unbound;
                }
                return Err(SocketErr::AddressInUse);
            }
            req_addr
        };
        self.udp_bound.insert((owner, resolved), id);
        if let Some(st) = self.udp_sockets.get_mut(&id) {
            st.phase = UdpPhase::Bound {
                local: resolved,
                remote: None,
            };
        }
        Ok(resolved)
    }

    /// Transitions a bound UDP socket into streaming mode (optionally connected to `remote`).
    pub fn udp_stream(&mut self, id: SocketId, remote: Option<VirtAddr>) -> Result<(), SocketErr> {
        let st = self.udp_sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if let Some(r) = remote
            && (r.ip.is_v6() != st.is_v6 || r.ip.is_unspecified() || r.port == 0)
        {
            return Err(SocketErr::InvalidArgument);
        }
        match st.phase {
            UdpPhase::Bound { local, .. } => {
                st.phase = UdpPhase::Bound { local, remote };
                if let Some(r) = remote {
                    st.recv_queue.retain(|d| d.remote == r);
                }
                Ok(())
            }
            _ => Err(SocketErr::InvalidState),
        }
    }

    /// Clears the connected remote peer on a bound UDP socket.
    pub fn udp_disconnect(&mut self, id: SocketId) -> Result<(), SocketErr> {
        let st = self.udp_sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        match st.phase {
            UdpPhase::Bound {
                local,
                remote: Some(_),
            } => {
                st.phase = UdpPhase::Bound {
                    local,
                    remote: None,
                };
                Ok(())
            }
            _ => Err(SocketErr::InvalidState),
        }
    }

    /// Returns the bound local address of UDP socket `id`.
    pub fn udp_local_addr(&self, id: SocketId) -> Result<VirtAddr, SocketErr> {
        let st = self.udp_sockets.get(&id).ok_or(SocketErr::NotFound)?;
        match st.phase {
            UdpPhase::Bound { local, .. } => Ok(local),
            _ => Err(SocketErr::InvalidState),
        }
    }

    /// Returns the connected remote peer address of UDP socket `id`.
    pub fn udp_remote_addr(&self, id: SocketId) -> Result<VirtAddr, SocketErr> {
        let st = self.udp_sockets.get(&id).ok_or(SocketErr::NotFound)?;
        match st.phase {
            UdpPhase::Bound {
                remote: Some(r), ..
            } => Ok(r),
            _ => Err(SocketErr::InvalidState),
        }
    }

    /// Sends a UDP datagram at the hub's current virtual time, enforcing directed link partitions
    /// and deterministic delivery.
    pub fn udp_send(
        &mut self,
        id: SocketId,
        data: Vec<u8>,
        dest_override: Option<VirtAddr>,
    ) -> Result<(), SocketErr> {
        self.udp_send_at(id, data, dest_override, SimTimeNs(self.last_now_ns))
    }

    /// Sends a UDP datagram at virtual time `now`, honoring loopback isolation, partitions,
    /// loss/duplication, jitter/Pareto latency, link clogs, and bandwidth token buckets.
    pub fn udp_send_at(
        &mut self,
        id: SocketId,
        data: Vec<u8>,
        dest_override: Option<VirtAddr>,
        now: SimTimeNs,
    ) -> Result<(), SocketErr> {
        self.last_now_ns = self.last_now_ns.max(now.0);
        let (src_owner, is_v6, local, default_remote, send_buf_size, unicast_hop_limit) = {
            let st = self.udp_sockets.get(&id).ok_or(SocketErr::NotFound)?;
            match st.phase {
                UdpPhase::Bound { local, remote } => (
                    st.owner,
                    st.is_v6,
                    local,
                    remote,
                    st.options.send_buf_size,
                    st.options.unicast_hop_limit,
                ),
                _ => return Err(SocketErr::InvalidState),
            }
        };
        const MAX_IPV4_UDP_PAYLOAD: usize = 65_507;
        if (!is_v6 && data.len() > MAX_IPV4_UDP_PAYLOAD)
            || data.len() > (send_buf_size as usize).max(1)
        {
            return Err(SocketErr::InvalidArgument);
        }
        if let (Some(r), Some(d)) = (default_remote, dest_override)
            && d != r
        {
            return Err(SocketErr::InvalidArgument);
        }
        let dst = dest_override
            .or(default_remote)
            .ok_or(SocketErr::InvalidArgument)?;
        if dst.ip.is_v6() != is_v6 || dst.ip.is_unspecified() || dst.port == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let dst_id_opt = self.lookup_bound(&self.udp_bound, src_owner, dst);
        let Some(dst_id) = dst_id_opt else {
            // UDP datagram to unbound port is silently dropped (standard UDP semantics).
            return Ok(());
        };
        let dst_owner = self
            .udp_sockets
            .get(&dst_id)
            .ok_or(SocketErr::NotFound)?
            .owner;
        if self.is_link_blocked(src_owner, dst_owner)
            || (src_owner != dst_owner && unicast_hop_limit <= 1)
        {
            // Partitioned or TTL-expired cross-node UDP datagrams are deterministically dropped.
            return Ok(());
        }
        let mut duplicate = false;
        let mut delay_ns = self.default_delay_ns;
        if src_owner != dst_owner {
            if self.udp_pathology.loss_ppm > 0
                && self.pathology_rng.chance_ppm(self.udp_pathology.loss_ppm)
            {
                return Ok(());
            }
            if self.udp_pathology.duplicate_ppm > 0
                && self
                    .pathology_rng
                    .chance_ppm(self.udp_pathology.duplicate_ppm)
            {
                duplicate = true;
            }
            if self.udp_pathology.max_jitter_ns > 0 {
                let jitter = self
                    .pathology_rng
                    .gen_range_u64(0, self.udp_pathology.max_jitter_ns);
                delay_ns = delay_ns.saturating_add(jitter);
            }
            if self.grey_failure.pareto_scale_ns > 0 && self.grey_failure.pareto_max_ns > 0 {
                let u_bits = self.pathology_rng.next_u64() | 1;
                let tail = sample_pareto_tail_ns(
                    u_bits,
                    self.grey_failure.pareto_scale_ns,
                    self.grey_failure.pareto_alpha_x100,
                    self.grey_failure.pareto_max_ns,
                );
                delay_ns = delay_ns.saturating_add(tail);
            }
            if self.grey_failure.bandwidth_bytes_per_sec > 0 {
                let burst = (self.grey_failure.burst_bytes as u64).max(1);
                let bucket =
                    self.link_buckets
                        .entry((src_owner, dst_owner))
                        .or_insert(TokenBucketState {
                            tokens: burst,
                            last_refill_ns: now.0,
                            remainder_ns_bytes: 0,
                        });
                Self::refill_bucket(
                    bucket,
                    now,
                    self.grey_failure.bandwidth_bytes_per_sec,
                    burst,
                );
                let cost = (data.len() as u64).max(1);
                if bucket.tokens < cost {
                    return Ok(());
                }
                bucket.tokens = bucket.tokens.saturating_sub(cost);
            }
        }
        let mut deliver_at = now.saturating_add(delay_ns);
        if let Some(&clog_until) = self.clogged_links.get(&(src_owner, dst_owner))
            && clog_until > deliver_at
        {
            deliver_at = clog_until;
        }
        let sender_addr = VirtAddr {
            ip: if local.ip.is_unspecified() {
                if self.loopback_isolated && !dst.ip.is_loopback() {
                    if is_v6 {
                        VirtIp::node_cluster_ipv6(src_owner)
                    } else {
                        VirtIp::node_cluster_ipv4(src_owner)
                    }
                } else {
                    VirtIp::loopback(is_v6)
                }
            } else {
                local.ip
            },
            port: local.port,
        };
        if let Some(dst_st) = self.udp_sockets.get_mut(&dst_id)
            && let UdpPhase::Bound { remote, .. } = dst_st.phase
            && (remote.is_none() || remote == Some(sender_addr))
        {
            let copies = if duplicate { 2 } else { 1 };
            for copy_idx in 0..copies {
                let dgram = UdpDatagram {
                    data: data.clone(),
                    remote: sender_addr,
                };
                let copy_at = if copy_idx == 0 {
                    deliver_at
                } else {
                    deliver_at.saturating_add(1)
                };
                if copy_at <= now {
                    let queued: usize = dst_st.recv_queue.iter().map(|d| d.data.len()).sum();
                    let recv_cap = (dst_st.options.recv_buf_size as usize)
                        .min(self.max_recv_buf_bytes)
                        .max(1);
                    if queued.saturating_add(dgram.data.len()) <= recv_cap {
                        dst_st.recv_queue.push_back(dgram);
                    }
                } else {
                    dst_st.in_flight.push((copy_at, dgram, src_owner));
                }
            }
        }
        Ok(())
    }

    /// Pops up to `max_results` queued incoming UDP datagrams.
    pub fn udp_recv(
        &mut self,
        id: SocketId,
        max_results: usize,
    ) -> Result<Vec<UdpDatagram>, SocketErr> {
        let st = self.udp_sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if !matches!(st.phase, UdpPhase::Bound { .. }) {
            return Err(SocketErr::InvalidState);
        }
        let mut out = Vec::new();
        while out.len() < max_results {
            let Some(d) = st.recv_queue.pop_front() else {
                break;
            };
            out.push(d);
        }
        Ok(out)
    }

    /// Closes UDP socket `id` and releases its bound local port.
    pub fn udp_close(&mut self, id: SocketId) {
        if let Some(st) = self.udp_sockets.get_mut(&id) {
            let owner = st.owner;
            st.recv_queue.clear();
            st.in_flight.clear();
            let old = std::mem::replace(&mut st.phase, UdpPhase::Closed);
            if let UdpPhase::Bound { local, .. } = old
                && self.udp_bound.get(&(owner, local)) == Some(&id)
            {
                self.udp_bound.remove(&(owner, local));
            }
        }
    }

    /// Closes either a TCP or UDP socket by [`SocketId`], releasing any bound port.
    pub fn close_any(&mut self, id: SocketId) {
        if self.sockets.contains_key(&id) {
            self.close(id);
        } else if self.udp_sockets.contains_key(&id) {
            self.udp_close(id);
        }
    }

    /// Wipe all volatile TCP & UDP TCBs owned by `node` on crash and notify connected peers with `ConnectionReset`.
    pub fn crash_node(&mut self, node: NodeId) {
        let doomed_tcp: Vec<SocketId> = self
            .sockets
            .iter()
            .filter(|(_, st)| st.owner == node)
            .map(|(&id, _)| id)
            .collect();
        for id in doomed_tcp {
            if let Some(mut st) = self.sockets.remove(&id) {
                // Drain queued server-side sockets so connected clients receive RST immediately.
                let now_ns = SimTimeNs(self.last_now_ns);
                while let Some(queued_srv_id) = st.accept_queue.pop_front() {
                    if let Some(srv_st) = self.sockets.remove(&queued_srv_id)
                        && let TcpPhase::Connected { peer, .. } = srv_st.phase
                        && let Some(peer_owner) = self.sockets.get(&peer).map(|s| s.owner)
                    {
                        let blocked = self.is_link_blocked(node, peer_owner)
                            || self.is_link_clogged(node, peer_owner, now_ns);
                        if let Some(client_st) = self.sockets.get_mut(&peer) {
                            client_st.pending_fin = None;
                            if blocked {
                                let rst_at = now_ns.saturating_add(self.default_delay_ns.max(1));
                                client_st.pending_rst = Some((rst_at, node));
                            } else {
                                client_st.peer_reset = true;
                                client_st.pending_rst = None;
                                client_st.in_flight.clear();
                            }
                        }
                    }
                }
                match st.phase {
                    TcpPhase::Listening { local, .. } => {
                        if self.listeners.get(&(node, local)) == Some(&id) {
                            self.listeners.remove(&(node, local));
                        }
                        if self.bound_addrs.get(&(node, local)) == Some(&id) {
                            self.bound_addrs.remove(&(node, local));
                        }
                    }
                    TcpPhase::Bound { local }
                    | TcpPhase::ListenPending { local, .. }
                    | TcpPhase::Connecting { local, .. } => {
                        if self.bound_addrs.get(&(node, local)) == Some(&id) {
                            self.bound_addrs.remove(&(node, local));
                        }
                    }
                    TcpPhase::Connected { local, peer, .. } => {
                        if self.bound_addrs.get(&(node, local)) == Some(&id) {
                            self.bound_addrs.remove(&(node, local));
                        }
                        if let Some(peer_owner) = self.sockets.get(&peer).map(|s| s.owner) {
                            let blocked = self.is_link_blocked(node, peer_owner)
                                || self.is_link_clogged(node, peer_owner, now_ns);
                            if let Some(peer_st) = self.sockets.get_mut(&peer) {
                                peer_st.pending_fin = None;
                                if blocked {
                                    let rst_at =
                                        now_ns.saturating_add(self.default_delay_ns.max(1));
                                    peer_st.pending_rst = Some((rst_at, node));
                                } else {
                                    peer_st.peer_reset = true;
                                    peer_st.pending_rst = None;
                                    peer_st.in_flight.clear();
                                }
                            }
                        }
                    }
                    TcpPhase::Unbound | TcpPhase::Binding { .. } | TcpPhase::Closed => {}
                }
            }
        }

        let doomed_udp: Vec<SocketId> = self
            .udp_sockets
            .iter()
            .filter(|(_, st)| st.owner == node)
            .map(|(&id, _)| id)
            .collect();
        for id in doomed_udp {
            if let Some(st) = self.udp_sockets.remove(&id)
                && let UdpPhase::Bound { local, .. } = st.phase
                && self.udp_bound.get(&(node, local)) == Some(&id)
            {
                self.udp_bound.remove(&(node, local));
            }
        }
    }

    // ========================================================================
    // Per-socket options (WASI 0.2 & 0.3)
    // ========================================================================

    /// Returns the current [`TcpSocketOptions`] for TCP socket `id`.
    pub fn tcp_options(&self, id: SocketId) -> Result<TcpSocketOptions, SocketErr> {
        let st = self.sockets.get(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        Ok(st.options)
    }

    /// Enables or disables TCP keep-alive probes on socket `id`.
    pub fn set_tcp_keep_alive_enabled(&mut self, id: SocketId, val: bool) -> Result<(), SocketErr> {
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.keep_alive_enabled = val;
        Ok(())
    }

    /// Sets the TCP keep-alive idle duration in nanoseconds (`> 0`).
    pub fn set_tcp_keep_alive_idle_time(&mut self, id: SocketId, ns: u64) -> Result<(), SocketErr> {
        if ns == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.keep_alive_idle_ns = ns;
        Ok(())
    }

    /// Sets the TCP keep-alive probe interval in nanoseconds (`> 0`).
    pub fn set_tcp_keep_alive_interval(&mut self, id: SocketId, ns: u64) -> Result<(), SocketErr> {
        if ns == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.keep_alive_interval_ns = ns;
        Ok(())
    }

    /// Sets the TCP keep-alive probe retry count (`> 0`).
    pub fn set_tcp_keep_alive_count(&mut self, id: SocketId, count: u32) -> Result<(), SocketErr> {
        if count == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.keep_alive_count = count;
        Ok(())
    }

    /// Sets the IP hop limit / TTL (`1..=255`) for TCP socket `id`.
    pub fn set_tcp_hop_limit(&mut self, id: SocketId, hop_limit: u8) -> Result<(), SocketErr> {
        if hop_limit == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.hop_limit = hop_limit;
        Ok(())
    }

    /// Sets the receive buffer size hint (`> 0`) for TCP socket `id`.
    pub fn set_tcp_recv_buf_size(&mut self, id: SocketId, size: u64) -> Result<(), SocketErr> {
        if size == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.recv_buf_size = size;
        Ok(())
    }

    /// Sets the send buffer size hint (`> 0`) for TCP socket `id`.
    pub fn set_tcp_send_buf_size(&mut self, id: SocketId, size: u64) -> Result<(), SocketErr> {
        if size == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.send_buf_size = size;
        Ok(())
    }

    /// Sets the pending connection backlog limit (`> 0`) for TCP socket `id`.
    pub fn set_tcp_listen_backlog_size(
        &mut self,
        id: SocketId,
        size: u64,
    ) -> Result<(), SocketErr> {
        if size == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, TcpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        let capped = size.min(4096);
        st.options.listen_backlog_size = capped;
        if let TcpPhase::Listening { backlog, .. } | TcpPhase::ListenPending { backlog, .. } =
            &mut st.phase
        {
            *backlog = (capped as usize).max(1);
        }
        Ok(())
    }

    /// Register a deterministic hostname (e.g. `node0`) in the virtual DNS table.
    pub fn register_dns_host(&mut self, name: impl Into<String>, ips: Vec<VirtIp>) {
        let key = name.into().trim_end_matches('.').to_ascii_lowercase();
        if !key.is_empty() && !ips.is_empty() {
            self.dns_hosts.insert(key, ips);
        }
    }

    /// Resolve a hostname or literal IP deterministically (case-insensitive, trailing-dot safe).
    pub fn resolve_dns(&self, name: &str) -> Result<Vec<VirtIp>, SocketErr> {
        if name.is_empty() {
            return Err(SocketErr::InvalidArgument);
        }
        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            return Ok(vec![match ip {
                std::net::IpAddr::V4(v4) => VirtIp::V4(v4.octets()),
                std::net::IpAddr::V6(v6) => VirtIp::V6(v6.segments()),
            }]);
        }
        if name.chars().any(|c| c.is_whitespace() || c == ':') {
            return Err(SocketErr::InvalidArgument);
        }
        let norm = name.trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty()
            || !norm
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(SocketErr::InvalidArgument);
        }
        if norm == "localhost" {
            return Ok(vec![VirtIp::loopback(false), VirtIp::loopback(true)]);
        }
        self.dns_hosts
            .get(&norm)
            .cloned()
            .ok_or(SocketErr::NotFound)
    }

    /// Resolves a hostname on behalf of `node`, failing with [`SocketErr::NotFound`] for
    /// non-local names when `node` is network-isolated.
    pub fn resolve_dns_for_node(&self, node: NodeId, name: &str) -> Result<Vec<VirtIp>, SocketErr> {
        if name.parse::<std::net::IpAddr>().is_ok()
            || name.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        {
            return self.resolve_dns(name);
        }
        if self.isolated_nodes.contains(&node) {
            return Err(SocketErr::NotFound);
        }
        self.resolve_dns(name)
    }

    /// Returns the current [`UdpSocketOptions`] for UDP socket `id`.
    pub fn udp_options(&self, id: SocketId) -> Result<UdpSocketOptions, SocketErr> {
        let st = self.udp_sockets.get(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, UdpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        Ok(st.options)
    }

    /// Sets the IP unicast hop limit / TTL (`1..=255`) for UDP socket `id`.
    pub fn set_udp_unicast_hop_limit(
        &mut self,
        id: SocketId,
        hop_limit: u8,
    ) -> Result<(), SocketErr> {
        if hop_limit == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.udp_sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, UdpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.unicast_hop_limit = hop_limit;
        Ok(())
    }

    /// Sets the receive buffer size hint (`> 0`) for UDP socket `id`.
    pub fn set_udp_recv_buf_size(&mut self, id: SocketId, size: u64) -> Result<(), SocketErr> {
        if size == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.udp_sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, UdpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.recv_buf_size = size;
        Ok(())
    }

    /// Sets the send buffer size hint (`> 0`) for UDP socket `id`.
    pub fn set_udp_send_buf_size(&mut self, id: SocketId, size: u64) -> Result<(), SocketErr> {
        if size == 0 {
            return Err(SocketErr::InvalidArgument);
        }
        let st = self.udp_sockets.get_mut(&id).ok_or(SocketErr::NotFound)?;
        if matches!(st.phase, UdpPhase::Closed) {
            return Err(SocketErr::InvalidState);
        }
        st.options.send_buf_size = size;
        Ok(())
    }
}

/// Pure-integer fixed-point Pareto heavy-tail latency sampler (`scale * (u^(-1/alpha) - 1)`),
/// clamped to `max_ns`. Uses zero `f64`/`libm` transcendental calls so results are bit-exact
/// across Linux, macOS, and Windows (x86_64 and aarch64).
fn sample_pareto_tail_ns(u_bits: u64, scale_ns: u64, alpha_x100: u32, max_ns: u64) -> u64 {
    if scale_ns == 0 || max_ns == 0 {
        return 0;
    }
    let x = u_bits.max(1);
    // Exact fixed-point log2(x) in Q32.32: k = floor(log2(x)) in [0, 63].
    let k = 63 - x.leading_zeros();
    let mut m: u128 = u128::from(x) << (63 - k);
    let mut frac: u64 = 0;
    for bit in (0..32u32).rev() {
        m = (m * m) >> 63;
        if m >= (1u128 << 64) {
            frac |= 1u64 << bit;
            m >>= 1;
        }
    }
    let log2_x_q32: u64 = (u64::from(k) << 32) | frac;
    // -log2(u) where u = x / 2^64 => 64 - log2(x) in Q32.32.
    let neg_log2_u_q32: u64 = (64u64 << 32).saturating_sub(log2_x_q32);
    let alpha = u128::from(alpha_x100.max(105));
    let exp_q32: u128 = (u128::from(neg_log2_u_q32) * 100u128) / alpha;
    let exp_int = (exp_q32 >> 32) as u32;
    if exp_int >= 63 {
        return max_ns;
    }
    // Compute 2^f in Q32.32 for f in [0, 1) via ln(2)*f power series in Q40 fixed-point:
    // exp(y) = sum_{n=0..8} y^n / n!, where y = f * ln(2) < 0.6932.
    const LN2_Q40: u128 = 762_123_384_786; // round(ln(2) * 2^40)
    const ONE_Q40: u128 = 1u128 << 40;
    let f_q32 = exp_q32 & 0xFFFF_FFFF;
    let y_q40 = (f_q32 * LN2_Q40) >> 32;
    let mut term = ONE_Q40;
    let mut sum = ONE_Q40;
    for n in 1u128..=8u128 {
        term = (term * y_q40) >> 40;
        term /= n;
        sum += term;
    }
    let exp2_frac_q32 = sum >> 8; // Q40 -> Q32 (value in [1.0, 2.0))
    let pow_q32 = exp2_frac_q32.checked_shl(exp_int).unwrap_or(u128::MAX);
    let factor_q32 = pow_q32.saturating_sub(1u128 << 32);
    let raw_ns = factor_q32.saturating_mul(u128::from(scale_ns)) >> 32;
    raw_ns.min(u128::from(max_ns)) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasi_p2_tcp_multi_step_fsm_send_recv_crash_reset_and_snapshot() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let cli = hub.create_tcp(NodeId(1));
        let listen_addr = VirtAddr {
            ip: VirtIp::V4([127, 0, 0, 1]),
            port: 8080,
        };

        hub.start_bind(srv, listen_addr).unwrap();
        assert!(hub.is_ready(srv));
        assert_eq!(hub.finish_bind(srv).unwrap(), listen_addr);
        hub.start_listen(srv, 16).unwrap();
        assert!(hub.is_ready(srv));
        hub.finish_listen(srv).unwrap();
        assert!(!hub.is_ready(srv));

        hub.start_connect(cli, listen_addr).unwrap();
        assert!(hub.is_ready(cli));
        hub.finish_connect(cli).unwrap();
        assert!(hub.is_ready(srv));

        let accepted = hub.accept(srv).unwrap();
        assert_eq!(hub.send(cli, b"ping-raft").unwrap(), 9);
        assert!(hub.is_ready(accepted));
        assert_eq!(hub.recv(accepted, 64).unwrap(), b"ping-raft");

        let snap = hub.snapshot();
        hub.crash_node(NodeId(0));
        assert_eq!(hub.recv(cli, 64), Err(SocketErr::ConnectionReset));

        // Restoring pre-crash snapshot recovers connected state cleanly.
        hub.restore(&snap);
        assert_eq!(hub.send(accepted, b"pong").unwrap(), 4);
        assert_eq!(hub.recv(cli, 64).unwrap(), b"pong");

        // Partition blocks delivery until healed.
        let h_before_iso = hub.merkle_root();
        hub.set_node_isolated(NodeId(1), true);
        assert_ne!(
            h_before_iso,
            hub.merkle_root(),
            "isolation state must change socket merkle root"
        );
        assert_eq!(hub.send(cli, b"blocked").unwrap(), 7);
        assert_eq!(hub.recv(accepted, 64), Err(SocketErr::WouldBlock));
        hub.set_node_isolated(NodeId(1), false);
        assert_eq!(hub.send(cli, b"healed").unwrap(), 6);
        assert!(hub.deliver_ready(SimTimeNs(1)));
        assert_eq!(hub.recv(accepted, 64).unwrap(), b"blockedhealed");
    }

    #[test]
    fn wasi_p2_udp_datagram_delivery_partition_drop_and_snapshot() {
        let mut hub = DetSocketHub::new();
        let a = hub.create_udp(NodeId(0));
        let b = hub.create_udp(NodeId(1));
        let addr_a = VirtAddr {
            ip: VirtIp::V4([127, 0, 0, 1]),
            port: 9000,
        };
        let addr_b = VirtAddr {
            ip: VirtIp::V4([127, 0, 0, 1]),
            port: 9001,
        };

        hub.udp_start_bind(a, addr_a).unwrap();
        hub.udp_finish_bind(a).unwrap();
        hub.udp_stream(a, None).unwrap();

        hub.udp_start_bind(b, addr_b).unwrap();
        hub.udp_finish_bind(b).unwrap();
        hub.udp_stream(b, None).unwrap();

        hub.udp_send(a, b"hello-udp".to_vec(), Some(addr_b))
            .unwrap();
        assert!(hub.is_ready(b));
        let got = hub.udp_recv(b, 4).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, b"hello-udp");
        assert_eq!(got[0].remote, addr_a);

        // Bounded TCP receive buffer enforces partial writes & backpressure.
        let mut bp_hub = DetSocketHub::new();
        bp_hub.set_max_recv_buf_bytes(4);
        let ls = bp_hub.create_tcp(NodeId(0));
        let cl = bp_hub.create_tcp(NodeId(1));
        let addr = VirtAddr {
            ip: VirtIp::V4([127, 0, 0, 1]),
            port: 7070,
        };
        bp_hub.start_bind(ls, addr).unwrap();
        bp_hub.finish_bind(ls).unwrap();
        bp_hub.start_listen(ls, 4).unwrap();
        bp_hub.finish_listen(ls).unwrap();
        bp_hub.start_connect(cl, addr).unwrap();
        bp_hub.finish_connect(cl).unwrap();
        let ac = bp_hub.accept(ls).unwrap();
        assert_eq!(bp_hub.send(cl, b"abcdef").unwrap(), 4);
        assert_eq!(bp_hub.send(cl, b"ef"), Err(SocketErr::WouldBlock));
        assert_eq!(bp_hub.recv(ac, 2).unwrap(), b"ab");
        assert_eq!(bp_hub.send(cl, b"ef").unwrap(), 2);
        assert_eq!(bp_hub.recv(ac, 16).unwrap(), b"cdef");

        // Virtual TCP latency queue preserves contiguous FIFO stream ordering.
        bp_hub.set_max_recv_buf_bytes(64);
        bp_hub.set_default_delay_ns(15_000_000);
        assert_eq!(
            bp_hub
                .send_at(cl, b"part1-", SimTimeNs::from_ms(0))
                .unwrap(),
            6
        );
        assert_eq!(
            bp_hub.send_at(cl, b"part2", SimTimeNs::from_ms(5)).unwrap(),
            5
        );
        assert!(!bp_hub.deliver_ready(SimTimeNs::from_ms(10)));
        assert_eq!(bp_hub.recv(ac, 16), Err(SocketErr::WouldBlock));
        assert!(bp_hub.deliver_ready(SimTimeNs::from_ms(15)));
        assert_eq!(bp_hub.recv(ac, 16).unwrap(), b"part1-");
        assert!(bp_hub.deliver_ready(SimTimeNs::from_ms(20)));
        assert_eq!(bp_hub.recv(ac, 16).unwrap(), b"part2");

        // Under partition, UDP datagrams are deterministically dropped.
        hub.set_link_partition(NodeId(0), NodeId(1), true);
        hub.udp_send(a, b"dropped".to_vec(), Some(addr_b)).unwrap();
        assert!(hub.udp_recv(b, 4).unwrap().is_empty());
    }

    #[test]
    fn wasi_p2_ipv6_tcp_udp_family_enforcement_and_snapshot() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp_with_family(NodeId(0), true);
        let cli = hub.create_tcp_with_family(NodeId(1), true);
        let v4_cli = hub.create_tcp_with_family(NodeId(2), false);

        let v6_any = VirtAddr::v6([0; 8], 9090);
        let v6_lo = VirtAddr::v6([0, 0, 0, 0, 0, 0, 0, 1], 9090);
        let v4_lo = VirtAddr::v4([127, 0, 0, 1], 9090);

        assert_eq!(hub.start_bind(srv, v4_lo), Err(SocketErr::InvalidArgument));
        assert_eq!(
            hub.start_connect(v4_cli, v6_lo),
            Err(SocketErr::InvalidArgument)
        );

        hub.start_bind(srv, v6_any).unwrap();
        assert_eq!(hub.finish_bind(srv).unwrap(), v6_any);
        hub.start_listen(srv, 8).unwrap();
        hub.finish_listen(srv).unwrap();

        hub.start_connect(cli, v6_lo).unwrap();
        let (cli_local, cli_remote) = hub.finish_connect(cli).unwrap();
        assert!(cli_local.ip.is_v6());
        assert_eq!(cli_remote, v6_lo);

        let accepted = hub.accept(srv).unwrap();
        assert_eq!(hub.tcp_is_v6(accepted), Some(true));
        let snap = hub.snapshot();
        let root_before = hub.merkle_root();

        assert_eq!(hub.send(cli, b"hello-v6").unwrap(), 8);
        assert_ne!(hub.merkle_root(), root_before);
        assert_eq!(hub.recv(accepted, 32).unwrap(), b"hello-v6");
        assert_eq!(hub.merkle_root(), root_before);

        let u_srv = hub.create_udp_with_family(NodeId(0), true);
        let u_cli = hub.create_udp_with_family(NodeId(1), true);
        let u_any = VirtAddr::v6([0; 8], 9091);
        let u_lo = VirtAddr::v6([0, 0, 0, 0, 0, 0, 0, 1], 9091);
        hub.udp_start_bind(u_srv, u_any).unwrap();
        hub.udp_finish_bind(u_srv).unwrap();
        hub.udp_start_bind(u_cli, VirtAddr::v6([0, 0, 0, 0, 0, 0, 0, 1], 0))
            .unwrap();
        hub.udp_finish_bind(u_cli).unwrap();
        assert_eq!(
            hub.udp_send(u_cli, b"bad".to_vec(), Some(v4_lo)),
            Err(SocketErr::InvalidArgument)
        );
        hub.udp_send(u_cli, b"dgram-v6".to_vec(), Some(u_lo))
            .unwrap();
        let rx = hub.udp_recv(u_srv, 4).unwrap();
        assert_eq!(rx.len(), 1);
        assert_eq!(rx[0].data, b"dgram-v6");

        hub.restore(&snap);
        assert_eq!(hub.merkle_root(), root_before);
    }

    #[test]
    fn tcp_delayed_fin_ordering_and_recv_buf_backpressure_drain() {
        let mut hub = DetSocketHub::new();
        hub.set_max_recv_buf_bytes(6);

        let srv = hub.create_tcp(NodeId(0));
        let cli = hub.create_tcp(NodeId(1));
        let addr = VirtAddr::v4([127, 0, 0, 1], 9500);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        let accepted = hub.accept(srv).unwrap();
        hub.set_default_delay_ns(10_000_000); // 10 ms virtual TCP latency

        // Backpressure: max_recv_buf_bytes=6 allows a partial 6-byte write, then WouldBlock.
        assert_eq!(
            hub.send_at(cli, b"abcdefgh", SimTimeNs::from_ms(5))
                .unwrap(),
            6
        );
        assert_eq!(
            hub.send_at(cli, b"gh", SimTimeNs::from_ms(5)),
            Err(SocketErr::WouldBlock)
        );

        // Close client write side immediately at t=5ms while bytes are still in flight (deliver @ 15ms).
        hub.shutdown(cli, false, true).unwrap();
        assert!(!hub.is_ready(accepted));
        assert_eq!(hub.next_delivery_ns(), Some(15_000_000));
        assert_eq!(hub.recv(accepted, 16), Err(SocketErr::WouldBlock));

        // Advance to t=15ms: all 6 bytes arrive before EOF is surfaced.
        assert!(hub.deliver_ready(SimTimeNs::from_ms(15)));
        assert!(hub.is_ready(accepted));
        assert_eq!(hub.recv(accepted, 16).unwrap(), b"abcdef");
        // Now recv_buf is empty and in_flight is empty, so EOF is surfaced cleanly.
        assert_eq!(hub.recv(accepted, 16).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn tcp_and_udp_socket_options_validate_and_hash() {
        let mut hub = DetSocketHub::new();
        let tcp = hub.create_tcp(NodeId(0));
        let udp = hub.create_udp(NodeId(0));

        assert_eq!(
            hub.set_tcp_hop_limit(tcp, 0),
            Err(SocketErr::InvalidArgument)
        );
        assert_eq!(
            hub.set_tcp_keep_alive_count(tcp, 0),
            Err(SocketErr::InvalidArgument)
        );
        assert_eq!(
            hub.set_tcp_recv_buf_size(tcp, 0),
            Err(SocketErr::InvalidArgument)
        );
        assert_eq!(
            hub.set_udp_unicast_hop_limit(udp, 0),
            Err(SocketErr::InvalidArgument)
        );

        let h0 = hub.merkle_root();
        hub.set_tcp_keep_alive_enabled(tcp, true).unwrap();
        hub.set_tcp_keep_alive_idle_time(tcp, 30_000_000_000)
            .unwrap();
        hub.set_tcp_keep_alive_interval(tcp, 5_000_000_000).unwrap();
        hub.set_tcp_keep_alive_count(tcp, 4).unwrap();
        hub.set_tcp_hop_limit(tcp, 32).unwrap();
        hub.set_tcp_recv_buf_size(tcp, 131072).unwrap();
        hub.set_tcp_send_buf_size(tcp, 131072).unwrap();
        hub.set_udp_unicast_hop_limit(udp, 16).unwrap();
        hub.set_udp_recv_buf_size(udp, 32768).unwrap();
        hub.set_udp_send_buf_size(udp, 32768).unwrap();
        assert_ne!(h0, hub.merkle_root());

        let topts = hub.tcp_options(tcp).unwrap();
        assert!(topts.keep_alive_enabled);
        assert_eq!(topts.hop_limit, 32);
        assert_eq!(topts.recv_buf_size, 131072);

        let uopts = hub.udp_options(udp).unwrap();
        assert_eq!(uopts.unicast_hop_limit, 16);
        assert_eq!(uopts.recv_buf_size, 32768);
    }

    #[test]
    fn tcp_ephemeral_port_duplicate_bind_and_connection_refused() {
        let mut hub = DetSocketHub::new();
        let s1 = hub.create_tcp(NodeId(0));
        let s2 = hub.create_tcp(NodeId(0));
        let cli = hub.create_tcp(NodeId(1));

        // Port 0 assigns a deterministic ephemeral port > 0.
        hub.start_bind(s1, VirtAddr::v4([127, 0, 0, 1], 0)).unwrap();
        let bound = hub.finish_bind(s1).unwrap();
        assert_ne!(bound.port, 0);

        // Binding a second socket to the exact same address fails with AddressInUse.
        hub.start_bind(s2, bound).unwrap();
        assert_eq!(hub.finish_bind(s2), Err(SocketErr::AddressInUse));

        // Connecting to a non-listening port fails with ConnectionRefused.
        hub.start_connect(cli, VirtAddr::v4([127, 0, 0, 1], 55555))
            .unwrap();
        assert_eq!(hub.finish_connect(cli), Err(SocketErr::ConnectionRefused));

        // Closing s1 releases its bound address for reuse.
        hub.close(s1);
        let s3 = hub.create_tcp(NodeId(0));
        hub.start_bind(s3, bound).unwrap();
        assert_eq!(hub.finish_bind(s3).unwrap(), bound);
    }

    #[test]
    fn tcp_listener_backlog_enforcement_and_option_inheritance() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([127, 0, 0, 1], 8800);
        hub.set_tcp_keep_alive_enabled(srv, true).unwrap();
        hub.set_tcp_hop_limit(srv, 42).unwrap();
        hub.set_tcp_listen_backlog_size(srv, 1).unwrap();

        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 1).unwrap();
        hub.finish_listen(srv).unwrap();

        // First client fits in backlog=1.
        let c1 = hub.create_tcp(NodeId(1));
        hub.start_connect(c1, addr).unwrap();
        hub.finish_connect(c1).unwrap();

        // Second client exceeds backlog=1 -> ConnectionRefused.
        let c2 = hub.create_tcp(NodeId(2));
        hub.start_connect(c2, addr).unwrap();
        assert_eq!(hub.finish_connect(c2), Err(SocketErr::ConnectionRefused));

        // Accepted socket must inherit listener options.
        let accepted = hub.accept(srv).unwrap();
        let opts = hub.tcp_options(accepted).unwrap();
        assert!(opts.keep_alive_enabled);
        assert_eq!(opts.hop_limit, 42);
    }

    #[test]
    fn directed_link_partition_is_asymmetric() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let cli = hub.create_tcp(NodeId(1));
        let addr = VirtAddr::v4([127, 0, 0, 1], 8801);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        let acc = hub.accept(srv).unwrap();

        // Block 1 -> 0 only; 0 -> 1 must still succeed.
        // Per RFC 9293 (no instant partition oracle), cli.send() buffers into in_flight
        // without delivering across the blocked link until healed.
        hub.set_link_partition(NodeId(1), NodeId(0), true);
        assert!(hub.is_link_blocked(NodeId(1), NodeId(0)));
        assert!(!hub.is_link_blocked(NodeId(0), NodeId(1)));
        assert_eq!(hub.send(cli, b"blocked").unwrap(), 7);
        assert_eq!(hub.recv(acc, 32), Err(SocketErr::WouldBlock));
        assert_eq!(hub.send(acc, b"allowed").unwrap(), 7);
        assert_eq!(hub.recv(cli, 32).unwrap(), b"allowed");
    }

    #[test]
    fn dns_resolution_custom_hosts_and_snapshot_restore() {
        let mut hub = DetSocketHub::new();
        assert_eq!(
            hub.resolve_dns("localhost").unwrap(),
            vec![
                VirtIp::V4([127, 0, 0, 1]),
                VirtIp::V6([0, 0, 0, 0, 0, 0, 0, 1])
            ]
        );
        assert_eq!(
            hub.resolve_dns("10.0.0.5").unwrap(),
            vec![VirtIp::V4([10, 0, 0, 5])]
        );
        assert_eq!(
            hub.resolve_dns("unknown.internal"),
            Err(SocketErr::NotFound)
        );

        let snap = hub.snapshot();
        hub.register_dns_host("raft-0.local", vec![VirtIp::V4([10, 1, 0, 1])]);
        assert_eq!(
            hub.resolve_dns("raft-0.local").unwrap(),
            vec![VirtIp::V4([10, 1, 0, 1])]
        );

        // Restoring pre-registration snapshot removes the custom DNS record.
        hub.restore(&snap);
        assert_eq!(hub.resolve_dns("raft-0.local"), Err(SocketErr::NotFound));
    }

    #[test]
    fn udp_connected_stream_disconnect_and_close() {
        let mut hub = DetSocketHub::new();
        let a = hub.create_udp(NodeId(0));
        let b = hub.create_udp(NodeId(1));
        let addr_a = VirtAddr::v4([127, 0, 0, 1], 9100);
        let addr_b = VirtAddr::v4([127, 0, 0, 1], 9101);

        hub.udp_start_bind(a, addr_a).unwrap();
        hub.udp_finish_bind(a).unwrap();
        hub.udp_start_bind(b, addr_b).unwrap();
        hub.udp_finish_bind(b).unwrap();

        hub.udp_stream(a, Some(addr_b)).unwrap();
        assert_eq!(hub.udp_local_addr(a).unwrap(), addr_a);
        assert_eq!(hub.udp_remote_addr(a).unwrap(), addr_b);
        hub.udp_stream(b, None).unwrap();

        // Connected UDP sends without specifying per-datagram destination.
        hub.udp_send(a, b"connected-dgram".to_vec(), None).unwrap();
        let rx = hub.udp_recv(b, 4).unwrap();
        assert_eq!(rx.len(), 1);
        assert_eq!(rx[0].data, b"connected-dgram");

        hub.udp_disconnect(a).unwrap();
        assert_eq!(hub.udp_remote_addr(a), Err(SocketErr::InvalidState));
        hub.udp_close(a);
        hub.udp_close(b);
    }

    #[test]
    fn tcp_jitter_clog_and_short_reads_preserve_strict_byte_order() {
        let mut hub = DetSocketHub::new();
        hub.set_pathology_seed(Seed64(42));
        hub.set_default_delay_ns(1_000_000);
        hub.set_tcp_pathology(TcpPathologyConfig {
            max_jitter_ns: 5_000_000,
            clog_prob_ppm: 250_000,
            clog_duration_ns: 10_000_000,
            max_read_chunk_bytes: Some(3),
            rst_prob_ppm: 0,
        });

        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 8080);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 16).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        let rtt_ns = hub.next_delivery_ns().unwrap();
        hub.deliver_ready(SimTimeNs(rtt_ns));
        hub.finish_connect(cli).unwrap();
        let accepted = hub.accept(srv).unwrap();

        let mut expected = Vec::new();
        for i in 0u8..40 {
            let chunk = [i, i.wrapping_add(1), i.wrapping_add(2), i.wrapping_add(3)];
            expected.extend_from_slice(&chunk);
            let n = hub
                .send_at(cli, &chunk, SimTimeNs(u64::from(i) * 100_000))
                .unwrap();
            assert_eq!(n, 4);
        }

        // Advance time until all in-flight segments arrive.
        while let Some(next_ns) = hub.next_delivery_ns() {
            hub.deliver_ready(SimTimeNs(next_ns));
        }

        let mut received = Vec::new();
        loop {
            match hub.recv(accepted, 1024) {
                Ok(bytes) => {
                    assert!(bytes.len() <= 3, "short-read cap must be enforced");
                    received.extend_from_slice(&bytes);
                }
                Err(SocketErr::WouldBlock) => break,
                Err(e) => panic!("unexpected recv error: {e:?}"),
            }
        }
        assert_eq!(received, expected, "TCP byte order must never be violated");
    }

    #[test]
    fn tcp_rst_pathology_resets_both_peers() {
        let mut hub = DetSocketHub::new();
        hub.set_pathology_seed(Seed64(7));
        hub.set_tcp_pathology(TcpPathologyConfig {
            rst_prob_ppm: 1_000_000,
            ..Default::default()
        });
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 2], 9000);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        let accepted = hub.accept(srv).unwrap();

        assert_eq!(
            hub.send_at(cli, b"hi", SimTimeNs(10)),
            Err(SocketErr::ConnectionReset)
        );
        assert_eq!(hub.recv(accepted, 16), Err(SocketErr::ConnectionReset));
    }

    #[test]
    fn udp_loss_and_duplicate_are_deterministic_and_snapshot_exact() {
        let mut hub = DetSocketHub::new();
        hub.set_pathology_seed(Seed64(99));
        hub.set_udp_pathology(UdpPathologyConfig {
            loss_ppm: 300_000,
            duplicate_ppm: 500_000,
            max_jitter_ns: 0,
        });
        let rx = hub.create_udp(NodeId(0));
        let rx_addr = VirtAddr::v4([10, 0, 0, 5], 5000);
        hub.udp_start_bind(rx, rx_addr).unwrap();
        hub.udp_finish_bind(rx).unwrap();

        let tx = hub.create_udp(NodeId(1));
        hub.udp_start_bind(tx, VirtAddr::v4([10, 0, 0, 6], 0))
            .unwrap();
        hub.udp_finish_bind(tx).unwrap();

        let snap = hub.snapshot();
        let root_before = hub.merkle_root();

        let mut run1 = Vec::new();
        for i in 0u8..30 {
            hub.udp_send(tx, vec![i], Some(rx_addr)).unwrap();
        }
        if let Ok(dgrams) = hub.udp_recv(rx, 128) {
            for d in dgrams {
                run1.push(d.data[0]);
            }
        }
        assert!(run1.len() != 30 || run1.windows(2).any(|w| w[0] == w[1]));

        hub.restore(&snap);
        assert_eq!(hub.merkle_root(), root_before);

        let mut run2 = Vec::new();
        for i in 0u8..30 {
            hub.udp_send(tx, vec![i], Some(rx_addr)).unwrap();
        }
        if let Ok(dgrams) = hub.udp_recv(rx, 128) {
            for d in dgrams {
                run2.push(d.data[0]);
            }
        }
        assert_eq!(run1, run2);
    }

    #[test]
    fn deliver_ready_respects_partitions_and_clogs() {
        let mut hub = DetSocketHub::new();
        hub.set_default_delay_ns(10);
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([127, 0, 0, 1], 9100);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 8).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        assert_eq!(hub.finish_connect(cli), Err(SocketErr::WouldBlock));
        hub.deliver_ready(SimTimeNs(20));
        hub.finish_connect(cli).unwrap();
        let accepted = hub.accept(srv).unwrap();

        hub.send_at(cli, b"hi", SimTimeNs(0)).unwrap();
        hub.set_link_partition(NodeId(1), NodeId(0), true);
        assert!(!hub.deliver_ready(SimTimeNs(20)));
        assert_eq!(hub.recv(accepted, 16), Err(SocketErr::WouldBlock));

        hub.set_link_partition(NodeId(1), NodeId(0), false);
        hub.clog_link(NodeId(1), NodeId(0), SimTimeNs(50));
        assert!(!hub.deliver_ready(SimTimeNs(40)));
        assert!(hub.deliver_ready(SimTimeNs(50)));
        assert_eq!(hub.recv(accepted, 16).unwrap(), b"hi");
    }

    #[test]
    fn wildcard_and_specific_bind_conflict_and_close_any_releases_udp() {
        let mut hub = DetSocketHub::new();
        let s1 = hub.create_tcp(NodeId(0));
        hub.start_bind(s1, VirtAddr::v4([0, 0, 0, 0], 9200))
            .unwrap();
        hub.finish_bind(s1).unwrap();

        let s2 = hub.create_tcp(NodeId(0));
        hub.start_bind(s2, VirtAddr::v4([127, 0, 0, 1], 9200))
            .unwrap();
        assert_eq!(hub.finish_bind(s2), Err(SocketErr::AddressInUse));

        let u1 = hub.create_udp(NodeId(0));
        let uaddr = VirtAddr::v4([127, 0, 0, 1], 9201);
        hub.udp_start_bind(u1, uaddr).unwrap();
        hub.udp_finish_bind(u1).unwrap();
        hub.close_any(u1);

        let u2 = hub.create_udp(NodeId(0));
        hub.udp_start_bind(u2, uaddr).unwrap();
        assert_eq!(hub.udp_finish_bind(u2), Ok(uaddr));
    }

    #[test]
    fn node_netns_isolates_loopback_and_routes_cluster_ips_with_rfc_gc() {
        let mut hub = DetSocketHub::new();
        hub.set_loopback_isolated(true);
        let ns0 = hub.register_node_netns(NodeId(0));
        let ns1 = hub.register_node_netns(NodeId(1));
        assert_eq!(ns0.cluster_ip, VirtIp::V4([10, 0, 0, 1]));
        assert_eq!(ns1.cluster_ip, VirtIp::V4([10, 0, 0, 2]));
        assert_eq!(
            hub.resolve_dns("node-0").unwrap(),
            vec![ns0.cluster_ip, VirtIp::node_cluster_ipv6(NodeId(0))]
        );

        // Both nodes can simultaneously bind 127.0.0.1:8080 without AddressInUse!
        let lo = VirtAddr::v4([127, 0, 0, 1], 8080);
        let s0 = hub.create_tcp(NodeId(0));
        hub.start_bind(s0, lo).unwrap();
        hub.finish_bind(s0).unwrap();
        hub.start_listen(s0, 4).unwrap();
        hub.finish_listen(s0).unwrap();
        assert_eq!(hub.tcp_rfc_state(s0), Some(TcpRfcState::Listen));

        let s1 = hub.create_tcp(NodeId(1));
        hub.start_bind(s1, lo).unwrap();
        hub.finish_bind(s1).unwrap();
        hub.start_listen(s1, 4).unwrap();
        hub.finish_listen(s1).unwrap();

        // Cross-node connect via 10.0.0.1 works cleanly!
        let srv_cluster = hub.create_tcp(NodeId(0));
        let caddr = VirtAddr {
            ip: ns0.cluster_ip,
            port: 9000,
        };
        hub.start_bind(srv_cluster, caddr).unwrap();
        hub.finish_bind(srv_cluster).unwrap();
        hub.start_listen(srv_cluster, 4).unwrap();
        hub.finish_listen(srv_cluster).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, caddr).unwrap();
        assert_eq!(hub.tcp_rfc_state(cli), Some(TcpRfcState::SynSent));
        hub.finish_connect(cli).unwrap();
        assert_eq!(hub.tcp_rfc_state(cli), Some(TcpRfcState::Established));
        let acc = hub.accept(srv_cluster).unwrap();

        // Half-close transitions RFC 9293 states cleanly and GC reclaims closed sockets.
        hub.shutdown(cli, false, true).unwrap();
        assert_eq!(hub.tcp_rfc_state(cli), Some(TcpRfcState::FinWait2));
        assert_eq!(hub.tcp_rfc_state(acc), Some(TcpRfcState::CloseWait));
        hub.close(cli);
        hub.close(acc);
        assert_eq!(hub.tcp_rfc_state(cli), Some(TcpRfcState::TimeWait));
        assert_eq!(hub.gc_closed_sockets(), 2);
        assert_eq!(hub.tcp_rfc_state(cli), None);
    }

    #[test]
    fn pareto_integer_sampler_is_monotonic_bounded_and_cross_platform_exact() {
        let small_u = sample_pareto_tail_ns(1u64 << 20, 1_000_000, 150, 50_000_000);
        let mid_u = sample_pareto_tail_ns(1u64 << 62, 1_000_000, 150, 50_000_000);
        let high_u = sample_pareto_tail_ns(u64::MAX, 1_000_000, 150, 50_000_000);
        assert_eq!(small_u, 50_000_000, "small u must hit clamp");
        assert!(mid_u > 0 && mid_u < 50_000_000, "mid u={mid_u}");
        assert!(
            high_u <= mid_u && high_u < 1_000,
            "u~1 tail must be ~0, got {high_u}"
        );
        // Monotonic non-increasing in u_bits
        let mut prev = u64::MAX;
        for shift in 1..=63u32 {
            let v = sample_pareto_tail_ns(1u64 << shift, 1_000_000, 150, 50_000_000);
            assert!(v <= prev, "Pareto tail must be monotonic non-increasing");
            prev = v;
        }
    }

    #[test]
    fn tcp_send_avail_at_respects_bandwidth_bucket_and_merkle_root_hashes_buckets() {
        let mut hub = DetSocketHub::new();
        hub.set_grey_failure(GreyFailureConfig {
            bandwidth_bytes_per_sec: 1_000,
            burst_bytes: 100,
            ..Default::default()
        });
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9001);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();
        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        let _acc = hub.accept(srv).unwrap();

        assert_eq!(hub.tcp_send_avail_at(cli, SimTimeNs::ZERO).unwrap(), 100);
        let m0 = hub.merkle_root();
        assert_eq!(hub.send_at(cli, &[7u8; 100], SimTimeNs::ZERO).unwrap(), 100);
        assert_eq!(hub.tcp_send_avail_at(cli, SimTimeNs::ZERO).unwrap(), 0);
        assert_ne!(hub.merkle_root(), m0);
        assert!(hub.next_bandwidth_refill_ns(SimTimeNs::ZERO).is_some());
        // After 50ms at 1000 B/s, 50 bytes refill cleanly.
        assert_eq!(
            hub.tcp_send_avail_at(cli, SimTimeNs::from_ms(50)).unwrap(),
            50
        );
    }

    #[test]
    fn udp_loopback_isolation_timed_delivery_keepalive_and_isolated_dns() {
        let mut hub = DetSocketHub::new();
        hub.set_loopback_isolated(true);
        hub.set_default_delay_ns(5_000_000);
        hub.register_dns_host("db.internal", vec![VirtIp::V4([10, 0, 0, 5])]);

        // Isolated node cannot resolve external DNS but can still resolve localhost & literals.
        hub.set_node_isolated(NodeId(0), true);
        assert!(hub.resolve_dns_for_node(NodeId(0), "db.internal").is_err());
        assert!(hub.resolve_dns_for_node(NodeId(0), "localhost").is_ok());
        assert!(hub.resolve_dns_for_node(NodeId(0), "10.0.0.5").is_ok());
        hub.set_node_isolated(NodeId(0), false);
        assert!(hub.resolve_dns_for_node(NodeId(0), "db.internal").is_ok());

        // Two nodes can both bind UDP 127.0.0.1:9000 under loopback_isolated without colliding.
        let u0 = hub.create_udp(NodeId(0));
        let u1 = hub.create_udp(NodeId(1));
        let lo_addr = VirtAddr {
            ip: VirtIp::loopback(false),
            port: 9000,
        };
        hub.udp_start_bind(u0, lo_addr).unwrap();
        hub.udp_finish_bind(u0).unwrap();
        hub.udp_start_bind(u1, lo_addr).unwrap();
        hub.udp_finish_bind(u1).unwrap();

        // Timed UDP send queues in-flight and delivers on deliver_ready(now).
        hub.udp_send_at(u0, b"ping".to_vec(), Some(lo_addr), SimTimeNs(1_000_000))
            .unwrap();
        assert_eq!(hub.next_delivery_ns(), Some(6_000_000));
        assert!(hub.udp_recv(u0, 4).unwrap().is_empty());
        assert!(hub.deliver_ready(SimTimeNs(6_000_000)));
        let got = hub.udp_recv(u0, 4).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, b"ping");
        // Node 1's isolated loopback received nothing from node 0.
        assert!(hub.udp_recv(u1, 4).unwrap().is_empty());

        // TCP keep-alive resets a partitioned connection once idle + probes elapse.
        let srv = hub.create_tcp(NodeId(1));
        let srv_addr = VirtAddr {
            ip: VirtIp::V4([10, 0, 0, 2]),
            port: 8080,
        };
        hub.start_bind(srv, srv_addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(0));
        hub.start_connect(cli, srv_addr).unwrap();
        // Handshake takes 1 RTT (2 * 5ms = 10ms) from t=6ms -> ready at t=16ms.
        hub.deliver_ready(SimTimeNs(16_000_000));
        hub.finish_connect(cli).unwrap();
        let _acc = hub.accept(srv).unwrap();
        hub.set_tcp_keep_alive_enabled(cli, true).unwrap();
        hub.set_tcp_keep_alive_idle_time(cli, 10_000_000).unwrap();
        hub.set_tcp_keep_alive_interval(cli, 2_000_000).unwrap();
        hub.set_tcp_keep_alive_count(cli, 3).unwrap();

        hub.set_node_isolated(NodeId(1), true);
        // Before deadline (16M + 10M + 6M = 32M): still connected.
        assert!(hub.evaluate_keep_alives(SimTimeNs(31_000_000)).is_empty());
        // At deadline: keep-alive probes fail -> ConnectionReset.
        assert_eq!(hub.evaluate_keep_alives(SimTimeNs(32_000_000)), vec![cli]);
        assert_eq!(hub.recv(cli, 16), Err(SocketErr::ConnectionReset));
    }

    #[test]
    fn bandwidth_refill_in_deliver_ready_avoids_1ns_spin_livelock() {
        let mut hub = DetSocketHub::new();
        hub.set_grey_failure(GreyFailureConfig {
            bandwidth_bytes_per_sec: 1_000,
            burst_bytes: 10,
            ..Default::default()
        });
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9101);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        let _acc = hub.accept(srv).unwrap();

        // Drain the 10-byte burst completely at t=0.
        assert_eq!(hub.send_at(cli, &[1u8; 10], SimTimeNs(0)).unwrap(), 10);
        assert_eq!(
            hub.send_at(cli, b"x", SimTimeNs(0)),
            Err(SocketErr::WouldBlock)
        );

        // Exact next refill for 1 byte at 1000 B/s is 1_000_000 ns (1 ms), never 1 ns spin.
        assert_eq!(hub.next_bandwidth_refill_ns(SimTimeNs(0)), Some(1_000_000));
        assert_eq!(
            hub.next_bandwidth_refill_ns_for(SimTimeNs(0), 5),
            Some(5_000_000)
        );

        // deliver_ready refills the bucket cleanly and clears the refill wakeup.
        assert!(hub.deliver_ready(SimTimeNs(1_000_000)));
        assert_eq!(hub.next_bandwidth_refill_ns(SimTimeNs(1_000_000)), None);
        assert_eq!(hub.send_at(cli, b"x", SimTimeNs(1_000_000)).unwrap(), 1);

        // Non-divisible rate (3 B/s): verify exact nanosecond advancement with remainder tracking.
        let mut hub2 = DetSocketHub::new();
        hub2.set_grey_failure(GreyFailureConfig {
            bandwidth_bytes_per_sec: 3,
            burst_bytes: 1,
            ..Default::default()
        });
        let s2 = hub2.create_tcp(NodeId(0));
        hub2.start_bind(s2, addr).unwrap();
        hub2.finish_bind(s2).unwrap();
        hub2.start_listen(s2, 4).unwrap();
        hub2.finish_listen(s2).unwrap();
        let c2 = hub2.create_tcp(NodeId(1));
        hub2.start_connect(c2, addr).unwrap();
        hub2.finish_connect(c2).unwrap();
        let _a2 = hub2.accept(s2).unwrap();

        let mut now = 0u64;
        assert_eq!(hub2.send_at(c2, b"a", SimTimeNs(now)).unwrap(), 1);
        for _ in 0..5 {
            let next = hub2.next_bandwidth_refill_ns(SimTimeNs(now)).unwrap();
            assert!(
                next - now >= 333_333_333,
                "must advance by full token interval, not 1ns spin (delta={})",
                next - now
            );
            now = next;
            assert!(hub2.deliver_ready(SimTimeNs(now)));
            assert_eq!(hub2.next_bandwidth_refill_ns(SimTimeNs(now)), None);
            assert_eq!(hub2.send_at(c2, b"b", SimTimeNs(now)).unwrap(), 1);
        }
    }

    #[test]
    fn loopback_isolated_scopes_wildcard_and_prevents_udp_cross_node_leak() {
        let mut hub = DetSocketHub::new();
        hub.set_loopback_isolated(true);
        let ns0 = hub.register_node_netns(NodeId(0));
        let ns1 = hub.register_node_netns(NodeId(1));

        let any_tcp = VirtAddr::v4([0, 0, 0, 0], 8080);
        let any_udp = VirtAddr::v4([0, 0, 0, 0], 9090);
        let lo_udp = VirtAddr::v4([127, 0, 0, 1], 9090);

        // Node 0 and Node 1 can both bind 0.0.0.0:8080 (TCP) and 0.0.0.0:9090 (UDP) without collision.
        let t0 = hub.create_tcp(NodeId(0));
        hub.start_bind(t0, any_tcp).unwrap();
        hub.finish_bind(t0).unwrap();
        hub.start_listen(t0, 4).unwrap();
        hub.finish_listen(t0).unwrap();

        let t1 = hub.create_tcp(NodeId(1));
        hub.start_bind(t1, any_tcp).unwrap();
        hub.finish_bind(t1).unwrap();
        hub.start_listen(t1, 4).unwrap();
        hub.finish_listen(t1).unwrap();

        // Same-node 127.0.0.1:8080 still conflicts with Node 0's 0.0.0.0:8080.
        let t0_dup = hub.create_tcp(NodeId(0));
        hub.start_bind(t0_dup, VirtAddr::v4([127, 0, 0, 1], 8080))
            .unwrap();
        assert_eq!(hub.finish_bind(t0_dup), Err(SocketErr::AddressInUse));

        // Node 0 binds UDP 0.0.0.0:9090; Node 1 sends to 127.0.0.1:9090 before binding -> MUST NOT leak to Node 0!
        let u0 = hub.create_udp(NodeId(0));
        hub.udp_start_bind(u0, any_udp).unwrap();
        hub.udp_finish_bind(u0).unwrap();

        let u1_tx = hub.create_udp(NodeId(1));
        hub.udp_start_bind(u1_tx, VirtAddr::v4([127, 0, 0, 1], 0))
            .unwrap();
        hub.udp_finish_bind(u1_tx).unwrap();
        hub.udp_send(u1_tx, b"isolated-lo".to_vec(), Some(lo_udp))
            .unwrap();
        assert!(
            hub.udp_recv(u0, 4).unwrap().is_empty(),
            "Node 1 loopback UDP must never leak into Node 0's 0.0.0.0 listener"
        );

        // Node 1 binds its own UDP 0.0.0.0:9090 without collision and receives its own loopback traffic.
        let u1_rx = hub.create_udp(NodeId(1));
        hub.udp_start_bind(u1_rx, any_udp).unwrap();
        hub.udp_finish_bind(u1_rx).unwrap();
        hub.udp_send(u1_tx, b"node1-only".to_vec(), Some(lo_udp))
            .unwrap();
        assert!(hub.udp_recv(u0, 4).unwrap().is_empty());
        let rx1 = hub.udp_recv(u1_rx, 4).unwrap();
        assert_eq!(rx1.len(), 1);
        assert_eq!(rx1[0].data, b"node1-only");

        // Cross-node traffic to Node 0's cluster IP routes cleanly to Node 0's 0.0.0.0 bind.
        let cluster_udp = VirtAddr {
            ip: ns0.cluster_ip,
            port: 9090,
        };
        hub.udp_send(u1_tx, b"cross-cluster".to_vec(), Some(cluster_udp))
            .unwrap();
        let rx0 = hub.udp_recv(u0, 4).unwrap();
        assert_eq!(rx0.len(), 1);
        assert_eq!(rx0[0].data, b"cross-cluster");

        // Cross-node TCP connect to Node 1's cluster IP routes to Node 1's 0.0.0.0:8080 listener.
        let cli0 = hub.create_tcp(NodeId(0));
        hub.start_connect(
            cli0,
            VirtAddr {
                ip: ns1.cluster_ip,
                port: 8080,
            },
        )
        .unwrap();
        hub.finish_connect(cli0).unwrap();
        assert!(hub.accept(t1).is_ok());
        assert_eq!(hub.accept(t0), Err(SocketErr::WouldBlock));
    }

    #[test]
    fn keep_alive_deadline_included_in_next_delivery_and_next_wakeup() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9200);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect_at(cli, addr, SimTimeNs(1_000_000))
            .unwrap();
        hub.finish_connect_at(cli, SimTimeNs(1_000_000)).unwrap();
        let _acc = hub.accept(srv).unwrap();

        hub.set_tcp_keep_alive_enabled(cli, true).unwrap();
        hub.set_tcp_keep_alive_idle_time(cli, 10_000_000).unwrap();
        hub.set_tcp_keep_alive_interval(cli, 2_000_000).unwrap();
        hub.set_tcp_keep_alive_count(cli, 3).unwrap();

        // While peer is reachable, keep-alive does not force spurious wakeups.
        assert_eq!(hub.next_keep_alive_deadline_ns(), None);
        assert_eq!(hub.next_delivery_ns(), None);

        // Once peer is partitioned, wakeup scheduling surfaces exact deadline (1M + 10M + 6M = 17M).
        hub.set_link_partition(NodeId(1), NodeId(0), true);
        assert_eq!(hub.next_keep_alive_deadline_ns(), Some(17_000_000));
        assert_eq!(hub.next_delivery_ns(), Some(17_000_000));
        assert_eq!(hub.next_wakeup_ns(SimTimeNs(2_000_000)), Some(17_000_000));

        assert!(hub.deliver_ready(SimTimeNs(17_000_000)));
        assert_eq!(hub.recv(cli, 16), Err(SocketErr::ConnectionReset));
        assert_eq!(hub.next_keep_alive_deadline_ns(), None);
    }

    #[test]
    fn merkle_root_includes_token_bucket_remainder_ns_bytes() {
        let mut hub_a = DetSocketHub::new();
        hub_a.set_grey_failure(GreyFailureConfig {
            bandwidth_bytes_per_sec: 3,
            burst_bytes: 1,
            ..Default::default()
        });
        let srv = hub_a.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9300);
        hub_a.start_bind(srv, addr).unwrap();
        hub_a.finish_bind(srv).unwrap();
        hub_a.start_listen(srv, 4).unwrap();
        hub_a.finish_listen(srv).unwrap();
        let cli = hub_a.create_tcp(NodeId(1));
        hub_a.start_connect(cli, addr).unwrap();
        hub_a.finish_connect(cli).unwrap();
        let _acc = hub_a.accept(srv).unwrap();

        assert_eq!(hub_a.send_at(cli, b"a", SimTimeNs(0)).unwrap(), 1);
        let mut hub_b = hub_a.clone();
        // Advance hub_a by 100ms (0 whole tokens added, remainder_ns_bytes = 300_000_000).
        hub_a.deliver_ready(SimTimeNs(100_000_000));
        // Advance hub_b to the exact same last_refill_ns & tokens=0 by zeroing remainder_ns_bytes.
        hub_b.deliver_ready(SimTimeNs(100_000_000));
        hub_b
            .link_buckets
            .get_mut(&(NodeId(1), NodeId(0)))
            .unwrap()
            .remainder_ns_bytes = 0;

        assert_ne!(
            hub_a.merkle_root(),
            hub_b.merkle_root(),
            "TokenBucketState::remainder_ns_bytes must affect merkle_root"
        );
    }

    #[test]
    fn tcp_rfc_state_tracks_outbound_in_flight_segments_and_fin() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9400);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        let acc = hub.accept(srv).unwrap();

        hub.set_default_delay_ns(10_000_000);
        hub.send_at(cli, b"hello", SimTimeNs(0)).unwrap();
        hub.shutdown_at(cli, false, true, SimTimeNs(0)).unwrap();

        // Outbound data+FIN are in flight on `acc`, so `cli` must be FinWait1 (not FinWait2).
        assert_eq!(hub.tcp_rfc_state(cli), Some(TcpRfcState::FinWait1));
        assert_eq!(hub.tcp_rfc_state(acc), Some(TcpRfcState::Established));

        assert!(hub.deliver_ready(SimTimeNs(10_000_000)));
        assert_eq!(hub.tcp_rfc_state(cli), Some(TcpRfcState::FinWait2));
        assert_eq!(hub.tcp_rfc_state(acc), Some(TcpRfcState::CloseWait));
    }

    #[test]
    fn tcp_fin_respects_network_partitions_and_link_clogs() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9401);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        let acc = hub.accept(srv).unwrap();

        // Partition 1 -> 0 before close/shutdown: FIN must not arrive across the partition.
        hub.set_link_partition(NodeId(1), NodeId(0), true);
        hub.shutdown_at(cli, false, true, SimTimeNs(10)).unwrap();
        assert!(!hub.deliver_ready(SimTimeNs(20)));
        assert_eq!(hub.recv(acc, 16), Err(SocketErr::WouldBlock));

        // Heal partition but clog 1 -> 0 until t=50: FIN waits for clog expiry.
        hub.set_link_partition(NodeId(1), NodeId(0), false);
        hub.clog_link(NodeId(1), NodeId(0), SimTimeNs(50));
        assert_eq!(hub.next_delivery_ns(), Some(50));
        assert!(!hub.deliver_ready(SimTimeNs(40)));
        assert_eq!(hub.recv(acc, 16), Err(SocketErr::WouldBlock));

        assert!(hub.deliver_ready(SimTimeNs(50)));
        assert_eq!(hub.recv(acc, 16).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn finish_connect_respects_rtt_latency_and_link_clogs() {
        let mut hub = DetSocketHub::new();
        hub.set_default_delay_ns(5_000_000); // 5ms one-way => 10ms RTT
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9402);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect_at(cli, addr, SimTimeNs(0)).unwrap();
        assert!(!hub.is_ready(cli));
        assert_eq!(hub.next_delivery_ns(), Some(10_000_000));
        assert_eq!(
            hub.finish_connect_at(cli, SimTimeNs(9_000_000)),
            Err(SocketErr::WouldBlock)
        );

        // Clog reverse path until 25ms: handshake stalls until clog clears.
        hub.clog_link(NodeId(0), NodeId(1), SimTimeNs(25_000_000));
        assert_eq!(hub.next_delivery_ns(), Some(25_000_000));
        assert_eq!(
            hub.finish_connect_at(cli, SimTimeNs(10_000_000)),
            Err(SocketErr::WouldBlock)
        );
        assert!(hub.deliver_ready(SimTimeNs(25_000_000)));
        assert!(hub.is_ready(cli));
        assert!(hub.finish_connect_at(cli, SimTimeNs(25_000_000)).is_ok());
        assert!(hub.accept(srv).is_ok());
    }

    #[test]
    fn asymmetric_drop_links_and_partitioned_links_share_canonical_state() {
        let mut hub = DetSocketHub::new();
        hub.set_link_partition(NodeId(1), NodeId(2), true);
        assert!(
            hub.grey_failure()
                .asymmetric_drop_links
                .contains(&(NodeId(1), NodeId(2)))
        );
        assert!(hub.is_link_blocked(NodeId(1), NodeId(2)));
        assert!(!hub.is_link_blocked(NodeId(2), NodeId(1)));

        hub.set_link_partition(NodeId(1), NodeId(2), false);
        assert!(
            !hub.grey_failure()
                .asymmetric_drop_links
                .contains(&(NodeId(1), NodeId(2)))
        );
        assert!(!hub.is_link_blocked(NodeId(1), NodeId(2)));
    }

    #[test]
    fn send_uses_hub_now_and_close_with_unread_data_resets_and_clears_buffers() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        hub.start_bind(srv, VirtAddr::v4([10, 0, 0, 1], 9000))
            .unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, VirtAddr::v4([10, 0, 0, 1], 9000))
            .unwrap();
        hub.finish_connect_at(cli, SimTimeNs::from_ms(10)).unwrap();
        let acc = hub.accept(srv).unwrap();

        // Advance hub clock to 50ms, then call send() (must stamp at 50ms, not 0).
        hub.deliver_ready(SimTimeNs::from_ms(50));
        hub.send(cli, b"unread-payload").unwrap();
        hub.deliver_ready(SimTimeNs::from_ms(60));
        // Closing `acc` while `unread-payload` is still in recv_buf must send RST and clear buffers.
        hub.close_at(acc, SimTimeNs::from_ms(70));
        assert!(hub.sockets.get(&acc).unwrap().recv_buf.is_empty());
        assert!(hub.sockets.get(&cli).unwrap().peer_reset);
    }

    #[test]
    fn lookup_bound_routes_ipv6_cluster_ip_and_isolates_unspecified_under_loopback_isolation() {
        let mut hub = DetSocketHub::new();
        hub.set_loopback_isolated(true);
        let l1 = hub.create_tcp_with_family(NodeId(1), true);
        let v6_wild = VirtAddr {
            ip: VirtIp::unspecified(true),
            port: 8080,
        };
        hub.start_bind(l1, v6_wild).unwrap();
        hub.finish_bind(l1).unwrap();
        hub.start_listen(l1, 4).unwrap();
        hub.finish_listen(l1).unwrap();

        // Node 0 targeting Node 1's IPv6 ULA cluster IP fd00::2:8080 resolves Node 1's wildcard listener.
        let n1_v6 = VirtAddr {
            ip: VirtIp::V6([0xfd00, 0, 0, 0, 0, 0, 0, 2]),
            port: 8080,
        };
        assert_eq!(hub.lookup_bound(&hub.listeners, NodeId(0), n1_v6), Some(l1));
        // Under loopback_isolated, Node 0 targeting unspecified [::]:8080 must NOT cross into Node 1.
        assert_eq!(hub.lookup_bound(&hub.listeners, NodeId(0), v6_wild), None);
    }

    #[test]
    fn close_at_rst_respects_link_delay_and_partition() {
        let mut hub = DetSocketHub::new();
        hub.default_delay_ns = 10_000_000;
        let l = hub.create_tcp(NodeId(0));
        let addr = VirtAddr {
            ip: VirtIp::node_cluster_ipv4(NodeId(0)),
            port: 9001,
        };
        hub.start_bind(l, addr).unwrap();
        hub.finish_bind(l).unwrap();
        hub.start_listen(l, 16).unwrap();
        hub.finish_listen(l).unwrap();

        let c = hub.create_tcp(NodeId(1));
        hub.start_connect(c, addr).unwrap();
        hub.deliver_ready(SimTimeNs(20_000_000));
        hub.finish_connect(c).unwrap();
        let s = hub.accept(l).unwrap();

        // Deliver unread bytes to `s`, then partition Node 0 -> Node 1 before closing `s`.
        hub.send_at(c, b"unread", SimTimeNs(20_000_000)).unwrap();
        hub.deliver_ready(SimTimeNs(30_000_000));
        hub.set_link_partition(NodeId(0), NodeId(1), true);
        hub.close_at(s, SimTimeNs(30_000_000));

        // While partitioned, RST must NOT be delivered immediately.
        assert!(!hub.sockets.get(&c).unwrap().peer_reset);
        hub.deliver_ready(SimTimeNs(50_000_000));
        assert!(!hub.sockets.get(&c).unwrap().peer_reset);

        // Once healed and past delivery deadline, RST arrives.
        hub.set_link_partition(NodeId(0), NodeId(1), false);
        hub.deliver_ready(SimTimeNs(50_000_000));
        assert!(hub.sockets.get(&c).unwrap().peer_reset);
    }

    #[test]
    fn udp_close_clears_inflight_from_next_delivery_ns() {
        let mut hub = DetSocketHub::new();
        hub.default_delay_ns = 5_000_000;
        let rx = hub.create_udp(NodeId(0));
        let tx = hub.create_udp(NodeId(1));
        let addr = VirtAddr {
            ip: VirtIp::node_cluster_ipv4(NodeId(0)),
            port: 7000,
        };
        hub.udp_start_bind(rx, addr).unwrap();
        hub.udp_finish_bind(rx).unwrap();
        hub.udp_start_bind(
            tx,
            VirtAddr {
                ip: VirtIp::node_cluster_ipv4(NodeId(1)),
                port: 7001,
            },
        )
        .unwrap();
        hub.udp_finish_bind(tx).unwrap();
        hub.udp_send_at(tx, b"hi".to_vec(), Some(addr), SimTimeNs(1_000_000))
            .unwrap();
        assert_eq!(hub.next_delivery_ns(), Some(6_000_000));
        hub.udp_close(rx);
        assert_eq!(hub.next_delivery_ns(), None);
    }

    #[test]
    fn loopback_isolated_does_not_leak_non_cluster_ip_across_nodes() {
        let mut hub = DetSocketHub::new();
        hub.set_loopback_isolated(true);
        let l = hub.create_tcp(NodeId(0));
        let custom_addr = VirtAddr {
            ip: VirtIp::V4([192, 168, 1, 50]),
            port: 8080,
        };
        hub.start_bind(l, custom_addr).unwrap();
        hub.finish_bind(l).unwrap();
        hub.start_listen(l, 16).unwrap();
        hub.finish_listen(l).unwrap();

        assert_eq!(
            hub.lookup_bound(&hub.listeners, NodeId(0), custom_addr),
            Some(l)
        );
        assert_eq!(
            hub.lookup_bound(&hub.listeners, NodeId(1), custom_addr),
            None
        );
    }

    #[test]
    fn node_cluster_ipv4_roundtrips_above_65535() {
        let ip_a = VirtIp::node_cluster_ipv4(NodeId(0));
        let ip_b = VirtIp::node_cluster_ipv4(NodeId(65535));
        let ip_c = VirtIp::node_cluster_ipv4(NodeId(70000));
        assert_ne!(ip_a, ip_b);
        assert_eq!(DetSocketHub::node_for_cluster_ip(ip_a), Some(NodeId(0)));
        assert_eq!(DetSocketHub::node_for_cluster_ip(ip_b), Some(NodeId(65535)));
        assert_eq!(DetSocketHub::node_for_cluster_ip(ip_c), Some(NodeId(70000)));
    }

    #[test]
    fn swizzle_clog_and_grey_failure_are_deterministic() {
        let mut hub = DetSocketHub::new();
        hub.set_pathology_seed(Seed64(42));
        let nodes = [NodeId(0), NodeId(1), NodeId(2)];
        let clogged = hub.swizzle_clog_step(
            &nodes,
            SimTimeNs::from_ms(10),
            &SwizzleClogConfig::default(),
        );
        assert_eq!(clogged.len(), 2);
        assert!(hub.is_link_clogged(clogged[0].0, clogged[0].1, SimTimeNs::from_ms(100)));
        assert!(!hub.is_link_clogged(clogged[0].0, clogged[0].1, SimTimeNs::from_ms(300)));

        // Slow-loris 1-byte trickle + token-bucket + Pareto tail over TCP round-trip.
        let mut hub2 = DetSocketHub::new();
        let mut gf = GreyFailureConfig {
            pareto_scale_ns: 1_000_000,
            pareto_alpha_x100: 150,
            pareto_max_ns: 50_000_000,
            bandwidth_bytes_per_sec: 1_000_000,
            burst_bytes: 4096,
            ..Default::default()
        };
        gf.slow_loris_links.insert((NodeId(1), NodeId(0)));
        hub2.set_grey_failure(gf);

        let srv = hub2.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 8080);
        hub2.start_bind(srv, addr).unwrap();
        hub2.finish_bind(srv).unwrap();
        hub2.start_listen(srv, 4).unwrap();
        hub2.finish_listen(srv).unwrap();

        let cli = hub2.create_tcp(NodeId(1));
        hub2.start_connect(cli, addr).unwrap();
        hub2.finish_connect(cli).unwrap();
        let acc = hub2.accept(srv).unwrap();

        let payload = b"slow-loris-tcp-payload";
        let sent = hub2.send_at(cli, payload, SimTimeNs::from_ms(0)).unwrap();
        assert_eq!(sent, payload.len());
        hub2.deliver_ready(SimTimeNs::from_ms(100));
        // Slow-loris delivers 1 byte per recv call until the stream drains.
        let mut received = Vec::new();
        let mut chunks = 0usize;
        while received.len() < payload.len() {
            let chunk = hub2.recv(acc, 64).unwrap();
            assert_eq!(chunk.len(), 1, "slow-loris must trickle 1 byte per recv");
            received.extend_from_slice(&chunk);
            chunks += 1;
        }
        assert_eq!(chunks, payload.len());
        assert_eq!(received, payload);
    }

    #[test]
    fn c3_blocked_link_connect_and_send_avoid_instant_partition_oracle() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9501);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        // Partitioned connect must stay in SynSent (WouldBlock), not fail with ConnectionRefused.
        hub.set_link_partition(NodeId(1), NodeId(0), true);
        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        assert_eq!(
            hub.finish_connect_at(cli, SimTimeNs(10)),
            Err(SocketErr::WouldBlock)
        );
        assert_eq!(hub.tcp_rfc_state(cli), Some(TcpRfcState::SynSent));

        // Healing the partition lets the in-progress handshake complete cleanly.
        hub.set_link_partition(NodeId(1), NodeId(0), false);
        hub.finish_connect_at(cli, SimTimeNs(20)).unwrap();
        let acc = hub.accept(srv).unwrap();

        // Partitioned send buffers up to send window without delivering until healed.
        hub.set_link_partition(NodeId(1), NodeId(0), true);
        assert!(hub.tcp_send_avail(cli).unwrap() > 0);
        assert_eq!(hub.send_at(cli, b"queued", SimTimeNs(30)).unwrap(), 6);
        assert_eq!(hub.recv(acc, 16), Err(SocketErr::WouldBlock));

        hub.set_link_partition(NodeId(1), NodeId(0), false);
        assert!(hub.deliver_ready(SimTimeNs(40)));
        assert_eq!(hub.recv(acc, 16).unwrap(), b"queued");
    }

    #[test]
    fn c4_udp_jitter_is_decoupled_from_tcp_pathology() {
        let mut hub = DetSocketHub::new();
        hub.set_pathology_seed(Seed64(7));
        hub.set_tcp_pathology(TcpPathologyConfig {
            max_jitter_ns: 50_000_000,
            ..Default::default()
        });
        let rx = hub.create_udp(NodeId(0));
        let rx_addr = VirtAddr::v4([10, 0, 0, 1], 9502);
        hub.udp_start_bind(rx, rx_addr).unwrap();
        hub.udp_finish_bind(rx).unwrap();

        let tx = hub.create_udp(NodeId(1));
        hub.udp_start_bind(tx, VirtAddr::v4([10, 0, 0, 2], 9503))
            .unwrap();
        hub.udp_finish_bind(tx).unwrap();
        hub.udp_stream(tx, Some(rx_addr)).unwrap();

        // With UDP max_jitter_ns == 0, TCP jitter must NOT delay UDP datagrams.
        hub.udp_send_at(tx, b"fast".to_vec(), None, SimTimeNs(0))
            .unwrap();
        let got = hub.udp_recv(rx, 4).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, b"fast");

        // Setting UDP max_jitter_ns delays cross-node UDP datagrams and changes merkle_root.
        let r0 = hub.merkle_root();
        hub.set_udp_pathology(UdpPathologyConfig {
            loss_ppm: 0,
            duplicate_ppm: 0,
            max_jitter_ns: 10_000_000,
        });
        assert_ne!(r0, hub.merkle_root());
        let mut delayed = false;
        for i in 0..8u64 {
            hub.udp_send_at(tx, b"jit".to_vec(), None, SimTimeNs(i))
                .unwrap();
            if hub.udp_recv(rx, 4).unwrap().is_empty() {
                delayed = true;
                break;
            }
        }
        assert!(
            delayed,
            "udp_pathology.max_jitter_ns must delay UDP datagrams"
        );
    }

    #[test]
    fn c6_socket_buffer_limits_and_hop_limits_are_enforced() {
        let mut hub = DetSocketHub::new();
        hub.set_max_recv_buf_bytes(16);

        // TCP send_buf_size caps send window; hop_limit == 1 expires across nodes.
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9504);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.set_default_delay_ns(10);
        hub.set_tcp_send_buf_size(cli, 4).unwrap();
        hub.set_tcp_hop_limit(cli, 1).unwrap();
        hub.start_connect(cli, addr).unwrap();
        assert_eq!(hub.next_delivery_ns(), None);
        assert!(!hub.deliver_ready(SimTimeNs(25)));
        assert_eq!(
            hub.finish_connect_at(cli, SimTimeNs(25)),
            Err(SocketErr::WouldBlock)
        );

        hub.set_tcp_hop_limit(cli, 2).unwrap();
        hub.finish_connect_at(cli, SimTimeNs(25)).unwrap();
        let acc = hub.accept(srv).unwrap();
        hub.set_default_delay_ns(0);
        assert_eq!(hub.tcp_send_avail(cli).unwrap(), 4);
        hub.set_tcp_hop_limit(cli, 1).unwrap();
        assert_eq!(hub.send_at(cli, b"abcdefgh", SimTimeNs(30)).unwrap(), 4);
        assert_eq!(hub.next_delivery_ns(), None);
        assert!(!hub.deliver_ready(SimTimeNs(35)));
        assert_eq!(hub.recv(acc, 16), Err(SocketErr::WouldBlock));

        hub.set_tcp_hop_limit(cli, 2).unwrap();
        assert_eq!(hub.next_delivery_ns(), Some(30));
        assert!(hub.deliver_ready(SimTimeNs(40)));
        assert_eq!(hub.recv(acc, 16).unwrap(), b"abcd");

        // UDP send_buf_size rejects oversized datagrams; recv_buf_size is clamped by max_recv_buf_bytes;
        // unicast_hop_limit == 1 drops cross-node datagrams.
        let urx = hub.create_udp(NodeId(0));
        let uaddr = VirtAddr::v4([10, 0, 0, 1], 9505);
        hub.udp_start_bind(urx, uaddr).unwrap();
        hub.udp_finish_bind(urx).unwrap();
        hub.set_udp_recv_buf_size(urx, 1024 * 1024).unwrap();

        let utx = hub.create_udp(NodeId(1));
        hub.udp_start_bind(utx, VirtAddr::v4([10, 0, 0, 2], 9506))
            .unwrap();
        hub.udp_finish_bind(utx).unwrap();
        hub.udp_stream(utx, Some(uaddr)).unwrap();
        hub.set_udp_send_buf_size(utx, 8).unwrap();
        assert_eq!(
            hub.udp_send(utx, vec![0u8; 9], None),
            Err(SocketErr::InvalidArgument)
        );

        // Cross-node hop_limit == 1 drops datagram.
        hub.set_udp_unicast_hop_limit(utx, 1).unwrap();
        hub.udp_send(utx, vec![1u8; 8], None).unwrap();
        assert!(hub.udp_recv(urx, 4).unwrap().is_empty());

        // With hop_limit == 2, max_recv_buf_bytes (16) clamps UDP recv_queue even though SO_RCVBUF is 1 MiB.
        hub.set_udp_unicast_hop_limit(utx, 2).unwrap();
        hub.udp_send(utx, vec![2u8; 8], None).unwrap();
        hub.udp_send(utx, vec![3u8; 8], None).unwrap();
        hub.udp_send(utx, vec![4u8; 8], None).unwrap();
        assert_eq!(hub.udp_recv(urx, 10).unwrap().len(), 2);
    }

    #[test]
    fn c7_ipv6_loopback_isolation_uses_cluster_ipv6_and_dns() {
        let mut hub = DetSocketHub::new();
        hub.set_loopback_isolated(true);
        hub.register_node_netns(NodeId(0));
        hub.register_node_netns(NodeId(1));
        let resolved = hub.resolve_dns("node-0").unwrap();
        assert!(resolved.contains(&VirtIp::node_cluster_ipv4(NodeId(0))));
        assert!(resolved.contains(&VirtIp::node_cluster_ipv6(NodeId(0))));

        let srv = hub.create_tcp_with_family(NodeId(0), true);
        let srv_addr = VirtAddr {
            ip: VirtIp::node_cluster_ipv6(NodeId(0)),
            port: 9507,
        };
        hub.start_bind(srv, srv_addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp_with_family(NodeId(1), true);
        hub.start_connect(cli, srv_addr).unwrap();
        let (local, _) = hub.finish_connect(cli).unwrap();
        assert_eq!(local.ip, VirtIp::node_cluster_ipv6(NodeId(1)));
    }

    #[test]
    fn c8_tcp_rfc_state_distinguishes_syn_received_closing_last_ack_and_closed() {
        let mut hub = DetSocketHub::new();
        // Closing an unconnected socket must yield Closed (not TimeWait).
        let unconnected = hub.create_tcp(NodeId(0));
        hub.close(unconnected);
        assert_eq!(hub.tcp_rfc_state(unconnected), Some(TcpRfcState::Closed));

        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([10, 0, 0, 1], 9508);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        // Server socket sitting in accept_queue before accept() must report SynReceived.
        let queued_srv = *hub.sockets.get(&srv).unwrap().accept_queue.front().unwrap();
        assert_eq!(
            hub.tcp_rfc_state(queued_srv),
            Some(TcpRfcState::SynReceived)
        );
        let acc = hub.accept(srv).unwrap();
        assert_eq!(acc, queued_srv);
        assert_eq!(hub.tcp_rfc_state(acc), Some(TcpRfcState::Established));

        // Unread bytes in recv_buf must NOT force Closing when peer FIN arrived and outbound FIN was ACKed.
        hub.send(cli, b"hello").unwrap();
        hub.shutdown(cli, false, true).unwrap();
        assert_eq!(hub.tcp_rfc_state(acc), Some(TcpRfcState::CloseWait));
        hub.shutdown(acc, false, true).unwrap();
        assert_eq!(hub.tcp_rfc_state(acc), Some(TcpRfcState::LastAck));

        // Closing a connected socket normally enters TimeWait.
        hub.close(cli);
        assert_eq!(hub.tcp_rfc_state(cli), Some(TcpRfcState::TimeWait));
    }
    #[test]
    fn next_delivery_ns_wakes_connecting_socket_after_partition_heal() {
        let mut hub = DetSocketHub::new();
        hub.set_default_delay_ns(10);
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([127, 0, 0, 1], 9100);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        hub.set_link_partition(NodeId(1), NodeId(0), true);
        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect_at(cli, addr, SimTimeNs(0)).unwrap();
        hub.deliver_ready(SimTimeNs(50));
        assert_eq!(
            hub.finish_connect_at(cli, SimTimeNs(50)),
            Err(SocketErr::WouldBlock)
        );
        hub.set_link_partition(NodeId(1), NodeId(0), false);
        assert_eq!(hub.next_delivery_ns(), Some(50));
    }

    #[test]
    fn crash_node_does_not_instant_reset_partitioned_peer() {
        let mut hub = DetSocketHub::new();
        hub.set_default_delay_ns(100);
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([127, 0, 0, 1], 9101);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect_at(cli, addr, SimTimeNs(0)).unwrap();
        hub.deliver_ready(SimTimeNs(200));
        hub.finish_connect_at(cli, SimTimeNs(200)).unwrap();
        let _acc = hub.accept(srv).unwrap();

        hub.set_link_partition(NodeId(0), NodeId(1), true);
        hub.crash_node(NodeId(0));
        assert_eq!(hub.recv(cli, 16), Err(SocketErr::WouldBlock));
    }
}
