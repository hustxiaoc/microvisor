//! Socket syscall handlers and `poll`/`ppoll` — Stage 3's second `impl
//! Kernel` block (the fields live in `crate::handlers`).
//!
//! The mapping from Linux socket calls to the netstack mirrors what gVisor's
//! `pkg/sentry/socket` does: the syscall layer owns *fd semantics* (states,
//! non-blocking flags, `SO_ERROR`), while the stack below owns *protocol
//! semantics* (handshakes, retransmission, buffers). Each handler therefore
//! has two halves: validate/translate at the fd layer, then drive the
//! netstack. Stage 14 moves blocking accept, connect, receive, and send waits
//! into the pending-syscall reactor so TCP handshakes and socket buffer
//! pressure no longer occupy syscall workers.
//!
//! Documented simplifications:
//! - `listen(backlog)` ignores the backlog: smoltcp queues one pending
//!   connection per listening socket.
//! - `setsockopt` accepts everything as a no-op (programs set options
//!   optimistically); `getsockopt` implements `SO_ERROR` and `SO_TYPE` and
//!   refuses the rest with `ENOPROTOOPT`.
//! - `sendmsg`/`recvmsg` support iovecs and addresses but no ancillary data
//!   (`EOPNOTSUPP` when `msg_controllen != 0`).
//! - `poll` on regular files reports immediately ready, per POSIX.

use std::time::{Duration, Instant};

use microvisor_abi::errno;
use microvisor_abi::socket::{
    self, AF_INET, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, SOCK_DGRAM, SOCK_STREAM,
    SOCK_TYPE_MASK, SockAddrIn,
};
use microvisor_netstack::{NetStack, TcpRecv};

use crate::child_mem;
use crate::fs::{FdEntry, SockKind, SockState, SocketEntry};
use crate::handlers::Kernel;
use crate::pollables::{PendingPoll, fd_readiness, signalfd_mask_ready};
use crate::reactor::PendingSyscall;
use crate::task::Task;
use crate::seccomp::Response;
use crate::trace;

/// `SOCK_NONBLOCK` (`asm-generic/socket.h`): may ride in socket()'s type arg.
const SOCK_NONBLOCK: i32 = 0o4000;
/// `MSG_DONTWAIT` (`linux/socket.h`).
const MSG_DONTWAIT: i32 = 0x40;
/// `SOCK_NONBLOCK`, as it rides in `accept4`'s flags argument.
const SOCK_NONBLOCK_C: i32 = 0o4000;
/// `SOCK_CLOEXEC`, likewise.
const SOCK_CLOEXEC_C: i32 = 0o2000000;
/// The only flags accepted by Linux `accept4(2)`.
const ACCEPT4_ALLOWED_FLAGS: i32 = SOCK_NONBLOCK_C | SOCK_CLOEXEC_C;
/// Default cap for one blocking connect (Linux would retry for ~2 minutes;
/// a sandbox tool should fail faster).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Maximum payload copied out of guest memory for one send operation.
///
/// This matches `child_mem::read`'s defensive allocation cap. Rejecting a
/// larger request is preferable to silently sending a truncated payload,
/// which would falsely report a valid TCP partial write and would violate
/// UDP datagram atomicity.
const MAX_SEND_COPY: u64 = 16 * 1024 * 1024;

/// Deferred state for `select(2)` and `pselect6(2)`.
///
/// The guest fd sets are copied and translated into pollfds during initial
/// dispatch. The reactor retains the translation tags and output pointers so
/// completion can rebuild the three Linux fd-set bitmaps without retaining a
/// syscall worker stack.
pub struct PendingSelect {
    task: std::sync::Arc<Task>,
    fds: Vec<socket::PollFd>,
    tags: Vec<(bool, bool)>,
    sets: SelectSets,
    nbytes: usize,
    deadline: Option<Instant>,
}

/// Deferred state for a blocking `accept(2)` or `accept4(2)`.
///
/// The listener and its smoltcp handle remain in the process fd table. The
/// continuation retains only the arguments needed to retry one nonblocking
/// accept snapshot and to write the optional peer address on completion.
pub struct PendingAccept {
    task: std::sync::Arc<Task>,
    fd: i32,
    addr: u64,
    addr_len: u64,
    flags: i32,
}

/// Deferred state for a blocking TCP `connect(2)`.
///
/// The initial syscall starts the smoltcp handshake exactly once. The
/// continuation retains the original fd and socket handle so every reactor
/// pass can reject a closed or replaced descriptor before touching netstack
/// state.
pub struct PendingConnect {
    task: std::sync::Arc<Task>,
    fd: i32,
    handle: microvisor_netstack::SocketHandle,
    deadline: Instant,
}

/// Deferred state for a blocking socket receive operation.
///
/// The continuation owns a copied output plan rather than borrowing guest
/// metadata. `recvmsg(2)` iovecs are imported before suspension, while data
/// buffers and address outputs remain guest pointers written only when the
/// receive completes.
pub struct PendingRecv {
    task: std::sync::Arc<Task>,
    fd: i32,
    handle: microvisor_netstack::SocketHandle,
    kind: SockKind,
    output: RecvOutput,
}

/// Deferred state for a blocking socket send operation.
///
/// Payload and destination metadata are copied before suspension because the
/// guest may mutate its buffers while seccomp keeps only the calling thread
/// blocked. Each retry revalidates the original fd and smoltcp handle.
pub struct PendingSend {
    task: std::sync::Arc<Task>,
    fd: i32,
    handle: microvisor_netstack::SocketHandle,
    kind: SockKind,
    data: Vec<u8>,
    destination: Option<SockAddrIn>,
}

impl PendingSend {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check send-buffer space, fd invalidation, and signal interruption.
    ///
    /// Any positive TCP partial write or complete UDP datagram wins over a
    /// simultaneously pending signal. If no bytes can be queued, a
    /// deliverable signal returns `EINTR` without consuming payload.
    pub fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match kernel.send_snapshot(
            &self.task,
            self.fd,
            self.handle,
            self.kind,
            &self.data,
            self.destination,
        ) {
            SendSnapshot::Complete(response) => Some(crate::signal::deliver_on_answer(
                &self.task,
                response,
            )),
            SendSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(
                    &self.task,
                    Response::ReturnErrno(errno::EINTR),
                ),
            ),
            SendSnapshot::Pending => None,
        }
    }
}

/// Result of one nonblocking send-buffer enqueue attempt.
enum SendSnapshot {
    /// A partial/full send, error, or fd invalidation completed the syscall.
    Complete(Response),
    /// The validated socket remains live but currently has no send space.
    Pending,
}

impl PendingRecv {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check data, EOF, fd invalidation, and virtual signal interruption.
    ///
    /// Data or EOF wins over a simultaneously pending signal, matching the
    /// other Stage 14 readiness continuations. A signal returns `EINTR`
    /// without consuming data when the receive queue is still empty.
    pub fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match kernel.recv_snapshot(
            &self.task,
            self.fd,
            self.handle,
            self.kind,
            &self.output,
        ) {
            RecvSnapshot::Complete(response) => Some(crate::signal::deliver_on_answer(
                &self.task,
                response,
            )),
            RecvSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(
                    &self.task,
                    Response::ReturnErrno(errno::EINTR),
                ),
            ),
            RecvSnapshot::Pending => None,
        }
    }
}

/// Guest-memory output shape retained by a pending receive.
enum RecvOutput {
    /// One contiguous data buffer and optional `recvfrom` source output.
    Flat {
        buf: u64,
        len: usize,
        src: u64,
        src_len: u64,
    },
    /// A copied `recvmsg` scatter list and its original message header.
    Message {
        msg: u64,
        iovecs: Vec<(u64, usize)>,
        capacity: usize,
        name: u64,
        name_len: usize,
    },
}

impl RecvOutput {
    /// Maximum number of payload bytes this request can accept.
    fn capacity(&self) -> usize {
        match self {
            Self::Flat { len, .. } => *len,
            Self::Message { capacity, .. } => *capacity,
        }
    }
}

/// Result of one nonblocking receive snapshot.
enum RecvSnapshot {
    /// Data, EOF, an error, or fd invalidation completed the syscall.
    Complete(Response),
    /// The validated socket remains live but has no receive event.
    Pending,
}

impl PendingConnect {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check handshake completion, virtual signals, and the Stage 3 timeout.
    ///
    /// A completed handshake or peer error wins over a simultaneously
    /// pending signal. Signals beat the timeout and leave the handshake in
    /// progress, matching Linux's interruptible blocking-connect model.
    pub fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match kernel.connect_snapshot(&self.task, self.fd, self.handle, false) {
            ConnectSnapshot::Complete(response) => Some(crate::signal::deliver_on_answer(
                &self.task,
                response,
            )),
            ConnectSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(
                    &self.task,
                    Response::ReturnErrno(errno::EINTR),
                ),
            ),
            ConnectSnapshot::Pending if Instant::now() >= self.deadline => {
                match kernel.connect_snapshot(&self.task, self.fd, self.handle, true) {
                    ConnectSnapshot::Complete(response) => Some(
                        crate::signal::deliver_on_answer(&self.task, response),
                    ),
                    ConnectSnapshot::Pending => unreachable!("expired connect must complete"),
                }
            }
            ConnectSnapshot::Pending => None,
        }
    }
}

/// Result of one nonblocking connect-progress snapshot.
enum ConnectSnapshot {
    /// The handshake succeeded, failed, timed out, or its fd was invalidated.
    Complete(Response),
    /// The same socket is still completing its TCP handshake.
    Pending,
}

impl PendingAccept {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check listener readiness, signal interruption, and fd invalidation.
    ///
    /// A completed handshake wins over a simultaneously pending signal, like
    /// the other Stage 14 readiness continuations. `None` leaves the seccomp
    /// notification parked without retaining a syscall worker.
    pub fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match kernel.accept_snapshot(
            &self.task,
            self.fd,
            self.addr,
            self.addr_len,
            self.flags,
        ) {
            AcceptSnapshot::Complete(response) => Some(crate::signal::deliver_on_answer(
                &self.task,
                response,
            )),
            AcceptSnapshot::WouldBlock if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(
                    &self.task,
                    Response::ReturnErrno(errno::EINTR),
                ),
            ),
            AcceptSnapshot::WouldBlock => None,
        }
    }
}

/// Result of one nonblocking accept attempt.
enum AcceptSnapshot {
    /// The syscall completed, including validation errors and successful fd
    /// installation.
    Complete(Response),
    /// The listener is valid but no handshake has completed yet.
    WouldBlock,
}

impl PendingSelect {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check select readiness, timeout, and signal interruption once.
    ///
    /// Readiness wins over a simultaneously pending signal. Timeout
    /// completion writes empty fd sets, matching Linux's destructive fd-set
    /// output contract.
    pub fn poll(&self, kernel: &Kernel) -> Option<Response> {
        let mut fds = self.fds.clone();
        match kernel.poll_fds_snapshot(&self.task, &mut fds) {
            Err(response) => Some(crate::signal::deliver_on_answer(&self.task, response)),
            Ok(ready) if ready > 0 => Some(crate::signal::deliver_on_answer(
                &self.task,
                complete_select(&self.task, &fds, &self.tags, self.sets, self.nbytes),
            )),
            Ok(_) if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR)),
            ),
            Ok(_) if timeout_zero(&self.deadline) => Some(crate::signal::deliver_on_answer(
                &self.task,
                complete_select(&self.task, &fds, &self.tags, self.sets, self.nbytes),
            )),
            Ok(_) => None,
        }
    }
}

/// Fetch the socket entry for `fd` mutably, or return the errno to send.
macro_rules! socket_entry {
    ($fs:expr, $fd:expr) => {
        match $fs.get_mut($fd) {
            Some(FdEntry::Socket(s)) => s,
            Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
            None => return Response::ReturnErrno(errno::EBADF),
        }
    };
}

/// Run `f` with the netstack, or fail with EAFNOSUPPORT when the sandbox was
/// started without `--net` (there is no stack to own the socket).
macro_rules! with_net {
    ($self:expr, $f:expr) => {{
        let mut guard = $self.net.lock().unwrap();
        match guard.as_mut() {
            Some(ns) => $f(ns),
            None => {
                trace!("socket op without --net -> EAFNOSUPPORT");
                return Response::ReturnErrno(errno::EAFNOSUPPORT);
            }
        }
    }};
}

impl Kernel {
    /// `socket(domain, type, protocol)` — `man 2 socket`. AF_INET only.
    pub(crate) fn sys_socket(&self, t: &Task, domain: u64, ty: u64, _protocol: u64) -> Response {
        let ty = ty as i32;
        if domain as u32 as u16 != AF_INET {
            trace!("socket(domain={domain}) -> EAFNOSUPPORT (AF_INET only)");
            return Response::ReturnErrno(errno::EAFNOSUPPORT);
        }
        let nonblocking = ty & SOCK_NONBLOCK != 0;
        let kind = match ty & SOCK_TYPE_MASK {
            SOCK_STREAM => SockKind::Tcp,
            SOCK_DGRAM => SockKind::Udp,
            _ => return Response::ReturnErrno(errno::ESOCKTNOSUPPORT),
        };
        let handle = with_net!(self, |ns: &mut NetStack| {
            Ok(match kind {
                SockKind::Tcp => ns.tcp_open(),
                SockKind::Udp => ns.udp_open(),
            })
        });
        let handle = match handle {
            Ok(h) => h,
            Err(e) => return Response::ReturnErrno(e),
        };
        let fd = t.proc_.files.lock().unwrap().install(FdEntry::Socket(SocketEntry {
            handle,
            kind,
            state: SockState::Fresh,
            peer: None,
            pending_error: 0,
            nonblocking,
        }));
        trace!("socket({kind:?}) -> fd {fd}");
        Response::ReturnValue(i64::from(fd))
    }

    /// `bind(sockfd, addr, len)` — `man 2 bind`.
    pub(crate) fn sys_bind(&self, t: &Task, fd: u64, addr: u64, len: u64) -> Response {
        let fd = fd as u32 as i32;
        let sa = match self.read_sockaddr(t, addr, len) {
            Ok(sa) => sa,
            Err(e) => return Response::ReturnErrno(e),
        };
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        if entry.state != SockState::Fresh {
            return Response::ReturnErrno(errno::EINVAL);
        }
        match entry.kind {
            SockKind::Tcp => {
                // TCP bind only records the port; smoltcp binds at listen().
                entry.state = SockState::Bound(sa.port);
                Response::ReturnValue(0)
            }
            SockKind::Udp => {
                let handle = entry.handle;
                drop(fs);
                let r = with_net!(self, |ns: &mut NetStack| ns
                    .udp_bind(handle, sa.port)
                    .map(|_| ()));
                if let Err(e) = r {
                    return Response::ReturnErrno(e);
                }
                let mut fs = t.proc_.files.lock().unwrap();
                if let Some(FdEntry::Socket(e)) = fs.get_mut(fd) {
                    e.state = SockState::Connected;
                }
                trace!("bind(udp, port={})", sa.port);
                Response::ReturnValue(0)
            }
        }
    }

    /// `listen(sockfd, backlog)` — `man 2 listen`. Backlog is ignored
    /// (smoltcp queues one pending connection; documented).
    pub(crate) fn sys_listen(&self, t: &Task, fd: u64, _backlog: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        if entry.kind != SockKind::Tcp {
            return Response::ReturnErrno(errno::EOPNOTSUPP);
        }
        let port = match entry.state {
            SockState::Fresh => 0, // listen without bind: ephemeral
            SockState::Bound(p) => p,
            _ => return Response::ReturnErrno(errno::EINVAL),
        };
        let handle = entry.handle;
        drop(fs);
        let r = with_net!(self, |ns: &mut NetStack| {
            if port == 0 {
                // Ephemeral: pick via the UDP-style allocator by binding a
                // throwaway... simpler: netstack listens on an ephemeral port
                // we choose here.
                let p = 49152 + (std::process::id() % 1000) as u16;
                ns.tcp_listen(handle, p)
            } else {
                ns.tcp_listen(handle, port)
            }
        });
        if let Err(e) = r {
            return Response::ReturnErrno(e);
        }
        let mut fs = t.proc_.files.lock().unwrap();
        if let Some(FdEntry::Socket(e)) = fs.get_mut(fd) {
            e.state = SockState::Listening;
        }
        trace!("listen(fd={fd}, port={port})");
        Response::ReturnValue(0)
    }

    /// `connect(sockfd, addr, len)` — `man 2 connect`.
    pub(crate) fn sys_connect(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        addr: u64,
        len: u64,
    ) -> Result<Response, PendingSyscall> {
        let fd = fd as u32 as i32;
        let sa = match self.read_sockaddr(&t, addr, len) {
            Ok(sa) => sa,
            Err(e) => return Ok(Response::ReturnErrno(e)),
        };
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = match fs.get_mut(fd) {
            Some(FdEntry::Socket(entry)) => entry,
            Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let (handle, kind, nonblocking) = (entry.handle, entry.kind, entry.nonblocking);
        match kind {
            SockKind::Udp => {
                // UDP connect is local bookkeeping: record the default peer.
                entry.peer = Some(sa);
                entry.state = SockState::Connected;
                Ok(Response::ReturnValue(0))
            }
            SockKind::Tcp => {
                match entry.state {
                    SockState::Connecting => {
                        return Ok(Response::ReturnErrno(libc::EALREADY));
                    }
                    SockState::Connected => {
                        return Ok(Response::ReturnErrno(errno::EISCONN));
                    }
                    SockState::Listening => {
                        return Ok(Response::ReturnErrno(errno::EISCONN));
                    }
                    SockState::Fresh | SockState::Bound(_) => {}
                }
                let mut net = self.net.lock().unwrap();
                let Some(ns) = net.as_mut() else {
                    return Ok(Response::ReturnErrno(errno::EAFNOSUPPORT));
                };
                if let Err(error) = ns.tcp_connect_start(handle, sa.ip, sa.port) {
                    return Ok(Response::ReturnErrno(error));
                }
                entry.state = SockState::Connecting;
                trace!("connect(fd={fd}, {sa:?}) -> handshake started");
                drop(net);
                drop(fs);
                if nonblocking {
                    Ok(Response::ReturnErrno(errno::EINPROGRESS))
                } else {
                    Err(PendingSyscall::Connect(PendingConnect {
                        task: t,
                        fd,
                        handle,
                        deadline: Instant::now() + CONNECT_TIMEOUT,
                    }))
                }
            }
        }
    }

    /// Observe one TCP handshake without sleeping or restarting it.
    ///
    /// The fd table remains locked while the netstack is inspected, matching
    /// the repository's `files → net` order and preventing close/dup2 from
    /// destroying or replacing the handle between validation and polling.
    fn connect_snapshot(
        &self,
        t: &Task,
        fd: i32,
        expected_handle: microvisor_netstack::SocketHandle,
        timed_out: bool,
    ) -> ConnectSnapshot {
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = match fs.get_mut(fd) {
            Some(FdEntry::Socket(entry))
                if entry.kind == SockKind::Tcp
                    && entry.state == SockState::Connecting
                    && entry.handle == expected_handle =>
            {
                entry
            }
            Some(FdEntry::Socket(_)) => {
                return ConnectSnapshot::Complete(Response::ReturnErrno(errno::EINVAL));
            }
            Some(_) => {
                return ConnectSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK));
            }
            None => return ConnectSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        };
        let mut net = self.net.lock().unwrap();
        let Some(ns) = net.as_mut() else {
            return ConnectSnapshot::Complete(Response::ReturnErrno(errno::EAFNOSUPPORT));
        };
        match ns.tcp_connect_status(expected_handle) {
            Some(Ok(())) => {
                entry.state = SockState::Connected;
                trace!("connect(fd={fd}) -> established");
                ConnectSnapshot::Complete(Response::ReturnValue(0))
            }
            Some(Err(error)) => {
                entry.state = SockState::Fresh;
                trace!("connect(fd={fd}) -> errno {error}");
                ConnectSnapshot::Complete(Response::ReturnErrno(error))
            }
            None if timed_out => {
                // The old blocking loop stopped driving at 20 seconds. Abort
                // explicitly so no hidden handshake survives after the guest
                // observes ETIMEDOUT, and permit a later reconnect attempt.
                ns.tcp_abort(expected_handle);
                entry.state = SockState::Fresh;
                trace!("connect(fd={fd}) -> ETIMEDOUT");
                ConnectSnapshot::Complete(Response::ReturnErrno(errno::ETIMEDOUT))
            }
            None => ConnectSnapshot::Pending,
        }
    }

    /// `accept(sockfd, addr, len)` — `man 2 accept`.
    ///
    /// smoltcp's listening socket *becomes* the connection, so accepting
    /// means: hand the established socket to the new fd, and install a fresh
    /// listener on the same port for the next client.
    pub(crate) fn sys_accept(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        addr: u64,
        addr_len: u64,
        flags: i32,
    ) -> Result<Response, PendingSyscall> {
        if flags & !ACCEPT4_ALLOWED_FLAGS != 0 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let fd = fd as u32 as i32;
        let nonblocking = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::Socket(entry))
                    if entry.kind == SockKind::Tcp
                        && entry.state == SockState::Listening =>
                {
                    // accept4's SOCK_NONBLOCK applies only to the returned
                    // open file description; it does not turn this wait into
                    // a nonblocking accept operation.
                    entry.nonblocking
                }
                Some(FdEntry::Socket(_)) => return Ok(Response::ReturnErrno(errno::EINVAL)),
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        match self.accept_snapshot(&t, fd, addr, addr_len, flags) {
            AcceptSnapshot::Complete(response) => Ok(response),
            AcceptSnapshot::WouldBlock if nonblocking => {
                Ok(Response::ReturnErrno(errno::EAGAIN))
            }
            AcceptSnapshot::WouldBlock => Err(PendingSyscall::Accept(PendingAccept {
                task: t,
                fd,
                addr,
                addr_len,
                flags,
            })),
        }
    }

    /// Attempt one nonblocking accept snapshot and finalize it if ready.
    ///
    /// The fd table is revalidated on every reactor pass because another
    /// guest thread may close or replace the listener while this notification
    /// is pending.
    fn accept_snapshot(
        &self,
        t: &Task,
        fd: i32,
        addr: u64,
        addr_len: u64,
        flags: i32,
    ) -> AcceptSnapshot {
        // Keep the fd table locked through the netstack handoff. Otherwise a
        // concurrent close/dup2 could replace this slot after the readiness
        // snapshot, causing us to consume a connection from an unreferenced
        // listener and overwrite an unrelated replacement descriptor.
        let mut fs = t.proc_.files.lock().unwrap();
        let handle = match fs.get(fd) {
            Some(FdEntry::Socket(entry))
                if entry.kind == SockKind::Tcp && entry.state == SockState::Listening =>
            {
                entry.handle
            }
            Some(FdEntry::Socket(_)) => {
                return AcceptSnapshot::Complete(Response::ReturnErrno(errno::EINVAL));
            }
            Some(_) => {
                return AcceptSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK));
            }
            None => return AcceptSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        };
        let mut net = self.net.lock().unwrap();
        let Some(ns) = net.as_mut() else {
            return AcceptSnapshot::Complete(Response::ReturnErrno(errno::EAFNOSUPPORT));
        };
        if !ns.tcp_is_established(handle) {
            return AcceptSnapshot::WouldBlock;
        }

        // The listener is now the connection. Swap in a fresh listener.
        let (local, remote) = ns.tcp_endpoints(handle);
        let local_port = local.map(|(_, p)| p).unwrap_or(0);
        let new_listener = ns.tcp_open();
        if let Err(e) = ns.tcp_listen(new_listener, local_port) {
            ns.remove(new_listener);
            return AcceptSnapshot::Complete(Response::ReturnErrno(e));
        }

        // Repoint the listening fd at the fresh listener; the established
        // handle moves to a brand-new fd.
        let Some(FdEntry::Socket(listener)) = fs.get_mut(fd) else {
            unreachable!("listener fd stayed locked during accept handoff");
        };
        listener.handle = new_listener;

        // Linux treats addrlen as a socklen_t pointer, not as the capacity
        // itself. Complete both guest-memory writes before publishing the new
        // fd; if either faults, abort the consumed connection while leaving
        // the replacement listener usable.
        if addr != 0
            && let Some((std::net::IpAddr::V4(v4), port)) = remote
        {
            let capacity = match child_mem::read(t.mem_pid(), addr_len, 4) {
                Ok(bytes) => u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize,
                Err(error) => {
                    ns.tcp_abort(handle);
                    ns.remove(handle);
                    return AcceptSnapshot::Complete(Response::ReturnErrno(errno_of(&error)));
                }
            };
            let bytes = socket::serialize_sockaddr_in(&SockAddrIn { ip: v4, port });
            let copied = capacity.min(bytes.len());
            if let Err(error) = child_mem::write(t.mem_pid(), addr, &bytes[..copied]) {
                ns.tcp_abort(handle);
                ns.remove(handle);
                return AcceptSnapshot::Complete(Response::ReturnErrno(errno_of(&error)));
            }
            if let Err(error) =
                child_mem::write(t.mem_pid(), addr_len, &(bytes.len() as u32).to_le_bytes())
            {
                ns.tcp_abort(handle);
                ns.remove(handle);
                return AcceptSnapshot::Complete(Response::ReturnErrno(errno_of(&error)));
            }
        }
        drop(net);

        let conn_fd = fs.install_flags(
            FdEntry::Socket(SocketEntry {
                handle,
                kind: SockKind::Tcp,
                state: SockState::Connected,
                peer: None,
                pending_error: 0,
                // Linux accept does not inherit O_NONBLOCK from the listener;
                // only accept4(SOCK_NONBLOCK) sets it on the new description.
                nonblocking: flags & SOCK_NONBLOCK_C != 0,
            }),
            flags & SOCK_CLOEXEC_C != 0,
            0,
        );
        drop(fs);

        trace!("accept(fd={fd}) -> fd {conn_fd}");
        AcceptSnapshot::Complete(Response::ReturnValue(i64::from(conn_fd)))
    }

    /// `sendto(sockfd, buf, len, flags, dest, destlen)` — `man 2 sendto`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_sendto(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        dest: u64,
        destlen: u64,
    ) -> Result<Response, PendingSyscall> {
        let fd = fd as u32 as i32;
        if len > MAX_SEND_COPY {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let data = match child_mem::read(t.mem_pid(), buf, len) {
            Ok(d) => d,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let dest = if dest != 0 {
            match self.read_sockaddr(&t, dest, destlen) {
                Ok(sa) => Some(sa),
                Err(e) => return Ok(Response::ReturnErrno(e)),
            }
        } else {
            None
        };
        self.send_bytes(t, fd, data, flags as i32, dest)
    }

    /// `recvfrom(sockfd, buf, len, flags, src, srclen)` — `man 2 recvfrom`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_recvfrom(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        src: u64,
        srclen: u64,
    ) -> Result<Response, PendingSyscall> {
        let fd = fd as u32 as i32;
        let dontwait = flags as i32 & MSG_DONTWAIT != 0;
        let (handle, kind, nonblocking) = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::Socket(entry)) => {
                    (entry.handle, entry.kind, entry.nonblocking)
                }
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        let nonblocking = nonblocking || dontwait;
        let output = RecvOutput::Flat {
            buf,
            len: len.min(16 * 1024 * 1024) as usize,
            src,
            src_len: srclen,
        };
        if output.capacity() == 0 && kind == SockKind::Tcp {
            return Ok(Response::ReturnValue(0));
        }
        match self.recv_snapshot(&t, fd, handle, kind, &output) {
            RecvSnapshot::Complete(response) => Ok(response),
            RecvSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
            RecvSnapshot::Pending => Err(PendingSyscall::Recv(PendingRecv {
                task: t,
                fd,
                handle,
                kind,
                output,
            })),
        }
    }

    /// `sendmsg(sockfd, msghdr, flags)` — `man 2 sendmsg`. Iovecs and the
    /// destination are supported; ancillary data is refused (`EOPNOTSUPP`).
    pub(crate) fn sys_sendmsg(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        msg: u64,
        flags: u64,
    ) -> Result<Response, PendingSyscall> {
        let hdr = match child_mem::read(t.mem_pid(), msg, 56) {
            Ok(h) => h,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let name = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let namelen = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
        let iov = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let iovlen = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let controllen = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
        if controllen > 0 {
            trace!("sendmsg with ancillary data -> EOPNOTSUPP");
            return Ok(Response::ReturnErrno(errno::EOPNOTSUPP));
        }
        if iovlen > 1024 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let mut data = Vec::new();
        let raw = match child_mem::read(t.mem_pid(), iov, iovlen * 16) {
            Ok(d) => d,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        for c in raw.chunks_exact(16) {
            let base = u64::from_le_bytes(c[0..8].try_into().unwrap());
            let l = u64::from_le_bytes(c[8..16].try_into().unwrap());
            let Ok(length) = usize::try_from(l) else {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            };
            let Some(total_length) = data.len().checked_add(length) else {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            };
            if total_length > MAX_SEND_COPY as usize {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            }
            match child_mem::read(t.mem_pid(), base, l) {
                Ok(d) => data.extend_from_slice(&d),
                Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
            }
        }
        let destination = if name != 0 {
            match self.read_sockaddr(&t, name, namelen) {
                Ok(address) => Some(address),
                Err(error) => return Ok(Response::ReturnErrno(error)),
            }
        } else {
            None
        };
        self.send_bytes(t, fd as u32 as i32, data, flags as i32, destination)
    }

    /// `recvmsg(sockfd, msghdr, flags)` — `man 2 recvmsg`. Iovecs are filled
    /// in order; `msg_flags` is set to 0; no ancillary data is produced.
    pub(crate) fn sys_recvmsg(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        msg: u64,
        flags: u64,
    ) -> Result<Response, PendingSyscall> {
        let hdr = match child_mem::read(t.mem_pid(), msg, 56) {
            Ok(h) => h,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let name = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let name_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        let iov = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let iovlen_raw = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        if iovlen_raw > 1024 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let iovlen = iovlen_raw as usize;

        let raw = match child_mem::read(t.mem_pid(), iov, (iovlen * 16) as u64) {
            Ok(d) => d,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let mut capacity = 0usize;
        let mut iovecs = Vec::with_capacity(iovlen);
        for c in raw.chunks_exact(16) {
            let base = u64::from_le_bytes(c[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(c[8..16].try_into().unwrap());
            let Ok(len) = usize::try_from(len) else {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            };
            capacity = match capacity.checked_add(len) {
                Some(total) => total.min(16 * 1024 * 1024),
                None => return Ok(Response::ReturnErrno(errno::EINVAL)),
            };
            iovecs.push((base, len));
        }

        let fd32 = fd as u32 as i32;
        let (handle, kind, nonblocking) = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd32) {
                Some(FdEntry::Socket(entry)) => {
                    (entry.handle, entry.kind, entry.nonblocking)
                }
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        let output = RecvOutput::Message {
            msg,
            iovecs,
            capacity,
            name,
            name_len,
        };
        if output.capacity() == 0 && kind == SockKind::Tcp {
            return Ok(Response::ReturnValue(0));
        }
        match self.recv_snapshot(&t, fd32, handle, kind, &output) {
            RecvSnapshot::Complete(response) => Ok(response),
            RecvSnapshot::Pending
                if nonblocking || flags as i32 & MSG_DONTWAIT != 0 =>
            {
                Ok(Response::ReturnErrno(errno::EAGAIN))
            }
            RecvSnapshot::Pending => Err(PendingSyscall::Recv(PendingRecv {
                task: t,
                fd: fd32,
                handle,
                kind,
                output,
            })),
        }
    }

    /// Attempt one socket receive and complete its retained guest output plan.
    ///
    /// The fd table remains locked through the netstack snapshot so a
    /// concurrent close or dup2 cannot invalidate the smoltcp handle between
    /// validation and data consumption.
    fn recv_snapshot(
        &self,
        t: &Task,
        fd: i32,
        expected_handle: microvisor_netstack::SocketHandle,
        expected_kind: SockKind,
        output: &RecvOutput,
    ) -> RecvSnapshot {
        let fs = t.proc_.files.lock().unwrap();
        match fs.get(fd) {
            Some(FdEntry::Socket(entry))
                if entry.handle == expected_handle && entry.kind == expected_kind => {}
            Some(FdEntry::Socket(_)) => {
                return RecvSnapshot::Complete(Response::ReturnErrno(errno::EINVAL));
            }
            Some(_) => return RecvSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return RecvSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        }
        let mut net = self.net.lock().unwrap();
        let Some(ns) = net.as_mut() else {
            return RecvSnapshot::Complete(Response::ReturnErrno(errno::EAFNOSUPPORT));
        };
        let received = match expected_kind {
            SockKind::Tcp => match ns.tcp_recv_once(expected_handle, output.capacity()) {
                Ok(Some(TcpRecv::Data(data))) => Some((data, None)),
                Ok(Some(TcpRecv::Eof)) => Some((Vec::new(), None)),
                Ok(None) => None,
                Err(error) => {
                    return RecvSnapshot::Complete(Response::ReturnErrno(error));
                }
            },
            SockKind::Udp => match ns.udp_recv_from_once(expected_handle, output.capacity()) {
                Ok(Some((data, ip, port))) => {
                    Some((data, Some(SockAddrIn { ip, port })))
                }
                Ok(None) => None,
                Err(error) => {
                    return RecvSnapshot::Complete(Response::ReturnErrno(error));
                }
            },
        };
        let Some((data, source)) = received else {
            return RecvSnapshot::Pending;
        };
        drop(net);
        drop(fs);
        RecvSnapshot::Complete(complete_recv_output(t, output, &data, source))
    }

    /// Shared immediate-or-pending send path for write/sendto/sendmsg.
    fn send_bytes(
        &self,
        t: std::sync::Arc<Task>,
        fd: i32,
        data: Vec<u8>,
        flags: i32,
        destination: Option<SockAddrIn>,
    ) -> Result<Response, PendingSyscall> {
        let (handle, kind, peer, nonblocking) = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::Socket(entry)) => {
                    (entry.handle, entry.kind, entry.peer, entry.nonblocking)
                }
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        let destination = match kind {
            SockKind::Tcp if destination.is_some() => {
                return Ok(Response::ReturnErrno(errno::EISCONN));
            }
            SockKind::Tcp => None,
            SockKind::Udp => match destination.or(peer) {
                Some(address) => Some(address),
                None => return Ok(Response::ReturnErrno(errno::ENOTCONN)),
            },
        };
        match self.send_snapshot(&t, fd, handle, kind, &data, destination) {
            SendSnapshot::Complete(response) => Ok(response),
            SendSnapshot::Pending
                if nonblocking || flags & MSG_DONTWAIT != 0 =>
            {
                Ok(Response::ReturnErrno(errno::EAGAIN))
            }
            SendSnapshot::Pending => Err(PendingSyscall::Send(PendingSend {
                task: t,
                fd,
                handle,
                kind,
                data,
                destination,
            })),
        }
    }

    /// Attempt one socket send without sleeping.
    ///
    /// The fd table remains locked through the netstack enqueue so close or
    /// dup2 cannot destroy/replace the expected handle between validation and
    /// payload consumption.
    fn send_snapshot(
        &self,
        t: &Task,
        fd: i32,
        expected_handle: microvisor_netstack::SocketHandle,
        expected_kind: SockKind,
        data: &[u8],
        destination: Option<SockAddrIn>,
    ) -> SendSnapshot {
        let fs = t.proc_.files.lock().unwrap();
        match fs.get(fd) {
            Some(FdEntry::Socket(entry))
                if entry.handle == expected_handle && entry.kind == expected_kind => {}
            Some(FdEntry::Socket(_)) => {
                return SendSnapshot::Complete(Response::ReturnErrno(errno::EINVAL));
            }
            Some(_) => return SendSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return SendSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        }
        let mut net = self.net.lock().unwrap();
        let Some(ns) = net.as_mut() else {
            return SendSnapshot::Complete(Response::ReturnErrno(errno::EAFNOSUPPORT));
        };
        let result = match expected_kind {
            SockKind::Tcp => ns.tcp_send_once(expected_handle, data),
            SockKind::Udp => {
                let Some(destination) = destination else {
                    return SendSnapshot::Complete(Response::ReturnErrno(errno::ENOTCONN));
                };
                ns.udp_send_to_once(
                    expected_handle,
                    data,
                    destination.ip,
                    destination.port,
                )
            }
        };
        match result {
            Ok(Some(sent)) => SendSnapshot::Complete(Response::ReturnValue(sent as i64)),
            Ok(None) => SendSnapshot::Pending,
            Err(error) => SendSnapshot::Complete(Response::ReturnErrno(error)),
        }
    }

    /// `shutdown(sockfd, how)` — `man 2 shutdown`. SHUT_WR/SHUT_RDWR send
    /// FIN; SHUT_RD is a local no-op at this stage (documented).
    pub(crate) fn sys_shutdown(&self, t: &Task, fd: u64, how: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        if entry.kind != SockKind::Tcp {
            return Response::ReturnErrno(errno::ENOTCONN);
        }
        let handle = entry.handle;
        drop(fs);
        if how == 1 || how == 2 {
            // SHUT_WR or SHUT_RDWR: orderly FIN. Errors are impossible to
            // report meaningfully from shutdown's simple contract here.
            let _ = with_net!(self, |ns: &mut NetStack| -> Result<(), i32> {
                ns.tcp_close(handle);
                Ok(())
            });
        }
        Response::ReturnValue(0)
    }

    /// `getsockname`/`getpeername(sockfd, addr, len)` — `man 2 getsockname`.
    pub(crate) fn sys_getsockname(&self, t: &Task, fd: u64, addr: u64, len_ptr: u64, peer: bool) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        let (handle, kind, state, stored_peer) = (entry.handle, entry.kind, entry.state, entry.peer);
        drop(fs);

        let result: Option<SockAddrIn> = match kind {
            SockKind::Udp => {
                if peer {
                    stored_peer
                } else {
                    let mut net = self.net.lock().unwrap();
                    net.as_mut().and_then(|ns| {
                        ns.udp_local_port(handle).map(|p| SockAddrIn {
                            ip: std::net::Ipv4Addr::UNSPECIFIED,
                            port: p,
                        })
                    })
                }
            }
            SockKind::Tcp => {
                let mut net = self.net.lock().unwrap();
                let Some(ns) = net.as_mut() else {
                    return Response::ReturnErrno(errno::EAFNOSUPPORT);
                };
                let (local, remote) = ns.tcp_endpoints(handle);
                let ep = if peer { remote } else { local };
                ep.and_then(|(ip, port)| match ip {
                    std::net::IpAddr::V4(v4) => Some(SockAddrIn { ip: v4, port }),
                    _ => None,
                })
                .or(if peer || state == SockState::Fresh {
                    None
                } else {
                    Some(SockAddrIn {
                        ip: std::net::Ipv4Addr::UNSPECIFIED,
                        port: 0,
                    })
                })
            }
        };
        let sa = match result {
            Some(sa) => sa,
            None => return Response::ReturnErrno(errno::ENOTCONN),
        };
        let bytes = socket::serialize_sockaddr_in(&sa);
        // Read the caller's buffer size, write min(len, 16), store back 16.
        let cap = match child_mem::read(t.mem_pid(), len_ptr, 4) {
            Ok(b) => u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let n = cap.min(16);
        if let Err(e) = child_mem::write(t.mem_pid(), addr, &bytes[..n]) {
            return Response::ReturnErrno(errno_of(&e));
        }
        let _ = child_mem::write(t.mem_pid(), len_ptr, &16u32.to_le_bytes());
        Response::ReturnValue(0)
    }

    /// `setsockopt` — accepted as no-ops (documented above).
    pub(crate) fn sys_setsockopt(
        &self,
        t: &Task,
        fd: u64,
        _level: u64,
        _optname: u64,
        _optval: u64,
        _optlen: u64,
    ) -> Response {
        let fd = fd as u32 as i32;
        let fs = t.proc_.files.lock().unwrap();
        if !matches!(fs.get(fd), Some(FdEntry::Socket(_))) {
            return Response::ReturnErrno(errno::EBADF);
        }
        trace!("setsockopt(fd={fd}) -> no-op (documented)");
        Response::ReturnValue(0)
    }

    /// `getsockopt` — `SO_ERROR` (returns and clears pending errors, the
    /// non-blocking-connect completion channel) and `SO_TYPE`.
    pub(crate) fn sys_getsockopt(
        &self,
        t: &Task,
        fd: u64,
        level: u64,
        optname: u64,
        optval: u64,
        optlen: u64,
    ) -> Response {
        let fd = fd as u32 as i32;
        if level as i32 != socket::SOL_SOCKET {
            return Response::ReturnErrno(errno::ENOPROTOOPT);
        }
        let value: i32 = match optname as i32 {
            socket::SO_ERROR => {
                // Snapshot what we need without holding the lock across the
                // netstack call.
                let (kind_state, handle) = {
                    let fs = t.proc_.files.lock().unwrap();
                    match fs.get(fd) {
                        Some(FdEntry::Socket(s)) => (s.state, Some(s.handle)),
                        Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                        None => return Response::ReturnErrno(errno::EBADF),
                    }
                };
                if kind_state == SockState::Connecting {
                    let handle = handle.unwrap();
                    let status: Result<Option<Result<(), i32>>, i32> =
                        with_net!(self, |ns: &mut NetStack| Ok(ns.tcp_connect_status(handle)));
                    let mut fs = t.proc_.files.lock().unwrap();
                    let entry = socket_entry!(fs, fd);
                    match status {
                        Ok(Some(Ok(()))) => entry.state = SockState::Connected,
                        Ok(Some(Err(e))) => entry.pending_error = e,
                        _ => {} // still in progress: SO_ERROR reads 0
                    }
                    entry.pending_error
                } else {
                    let mut fs = t.proc_.files.lock().unwrap();
                    let entry = socket_entry!(fs, fd);
                    let e = entry.pending_error;
                    entry.pending_error = 0; // SO_ERROR clears on read
                    e
                }
            }
            socket::SO_TYPE => {
                let fs = t.proc_.files.lock().unwrap();
                match fs.get(fd) {
                    Some(FdEntry::Socket(s)) => match s.kind {
                        SockKind::Tcp => SOCK_STREAM,
                        SockKind::Udp => SOCK_DGRAM,
                    },
                    Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                    None => return Response::ReturnErrno(errno::EBADF),
                }
            }
            other => {
                trace!("getsockopt(fd={fd}, opt={other}) -> ENOPROTOOPT");
                return Response::ReturnErrno(errno::ENOPROTOOPT);
            }
        };
        let cap = match child_mem::read(t.mem_pid(), optlen, 4) {
            Ok(b) => u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let n = cap.min(4);
        if let Err(e) = child_mem::write(t.mem_pid(), optval, &value.to_le_bytes()[..n]) {
            return Response::ReturnErrno(errno_of(&e));
        }
        let _ = child_mem::write(t.mem_pid(), optlen, &4u32.to_le_bytes());
        Response::ReturnValue(0)
    }

    /// `poll(fds, nfds, timeout_ms)` — `man 2 poll`.
    pub(crate) fn sys_poll(
        &self,
        t: std::sync::Arc<Task>,
        fds_ptr: u64,
        nfds: u64,
        timeout_ms: i32,
    ) -> Result<Response, PendingSyscall> {
        let deadline = if timeout_ms < 0 {
            None
        } else {
            Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
        };
        self.poll_common(t, fds_ptr, nfds, deadline)
    }

    /// `ppoll(fds, nfds, timeout_ts, sigmask, sigsetsize)` — `man 2 ppoll`.
    /// The signal mask is ignored (documented: signal delivery is Stage 4).
    pub(crate) fn sys_ppoll(
        &self,
        t: std::sync::Arc<Task>,
        fds_ptr: u64,
        nfds: u64,
        ts_ptr: u64,
        _sigmask: u64,
    ) -> Result<Response, PendingSyscall> {
        let deadline = if ts_ptr == 0 {
            None
        } else {
            match child_mem::read(t.mem_pid(), ts_ptr, 16) {
                Ok(b) => {
                    let sec = i64::from_le_bytes(b[0..8].try_into().unwrap());
                    let nsec = i64::from_le_bytes(b[8..16].try_into().unwrap());
                    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                        return Ok(Response::ReturnErrno(errno::EINVAL));
                    }
                    Some(Instant::now() + Duration::new(sec as u64, nsec as u32))
                }
                Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
            }
        };
        self.poll_common(t, fds_ptr, nfds, deadline)
    }

    /// The shared poll implementation: snapshot readiness, and if nothing is
    /// ready, sleep on the union of interesting host fds (netstack packet fd
    /// + stdio) bounded by the deadline, then re-check.
    fn poll_common(
        &self,
        t: std::sync::Arc<Task>,
        fds_ptr: u64,
        nfds: u64,
        deadline: Option<Instant>,
    ) -> Result<Response, PendingSyscall> {
        if nfds > 1024 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let bytes = match child_mem::read(t.mem_pid(), fds_ptr, nfds * 8) {
            Ok(b) => b,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let mut fds = socket::parse_pollfds(&bytes);
        match self.poll_fds_snapshot(&t, &mut fds) {
            Ok(ready) if ready > 0 || timeout_zero(&deadline) => {
                let out = socket::serialize_pollfds(&fds);
                Ok(match child_mem::write(t.mem_pid(), fds_ptr, &out) {
                    Ok(()) => Response::ReturnValue(ready as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                })
            }
            Ok(_) => Err(PendingSyscall::Poll(PendingPoll {
                task: t,
                fds_ptr,
                fds,
                deadline,
            })),
            Err(response) => Ok(response),
        }
    }

    /// Compute one nonblocking readiness snapshot for a pollfd vector.
    ///
    /// Host-backed descriptors use a zero-time native `poll(2)`; all virtual
    /// descriptors use [`fd_readiness`]. This method never sleeps and is
    /// therefore safe for both a syscall worker's initial check and the
    /// pending-syscall reactor's repeated checks.
    pub(crate) fn poll_fds_snapshot(
        &self,
        t: &Task,
        fds: &mut [socket::PollFd],
    ) -> Result<usize, Response> {
        let mut host_waits: Vec<libc::pollfd> = Vec::new();
        {
            let fs = t.proc_.files.lock().unwrap();
            let mut net = self.net.lock().unwrap();
            for f in &mut *fds {
                f.revents = 0;
                if f.fd < 0 {
                    continue;
                }
                if let Some(FdEntry::Stdio { host_fd } | FdEntry::Tty { host_fd }) = fs.get(f.fd) {
                    host_waits.push(libc::pollfd {
                        fd: *host_fd,
                        events: f.events as libc::c_short,
                        revents: 0,
                    });
                    continue;
                }
                if let Some(FdEntry::SignalFd(state)) = fs.get(f.fd) {
                    let mask = state.lock().unwrap().mask;
                    f.revents = fd_readiness(&fs, &mut net, f.fd, f.events as u32) as i16;
                    if signalfd_mask_ready(t, mask) {
                        f.revents |= POLLIN;
                    }
                    continue;
                }
                f.revents = fd_readiness(&fs, &mut net, f.fd, f.events as u32) as i16;
            }
            if let Some(ns) = net.as_mut() {
                host_waits.push(libc::pollfd {
                    fd: ns.raw_fd(),
                    events: POLLIN as libc::c_short,
                    revents: 0,
                });
            }
        }
        if !host_waits.is_empty() {
            // SAFETY: `host_waits` is a valid mutable pollfd array and the
            // zero timeout prevents this readiness snapshot from blocking.
            let result =
                unsafe { libc::poll(host_waits.as_mut_ptr(), host_waits.len() as libc::nfds_t, 0) };
            if result < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(Response::ReturnErrno(errno_of(&error)));
                }
            }
            let fs = t.proc_.files.lock().unwrap();
            for f in &mut *fds {
                if let Some(FdEntry::Stdio { host_fd } | FdEntry::Tty { host_fd }) = fs.get(f.fd)
                    && let Some(wait) = host_waits.iter().find(|wait| wait.fd == *host_fd)
                {
                    f.revents = wait.revents & (f.events | POLLERR | POLLHUP | POLLNVAL);
                }
            }
        }
        Ok(fds.iter().filter(|fd| fd.revents != 0).count())
    }

    /// `select(nfds, rfds, wfds, efds, timeout)` / `pselect6(...)` —
    /// `man 2 select`. The three fd_sets are translated onto the shared
    /// pollfd readiness loop and translated back: `POLLIN`/errors mark the
    /// read set, `POLLOUT` the write set; the except set is never reported
    /// (no OOB data exists in the sandbox — documented). `pselect6`'s
    /// sigmask is ignored, the same caveat as `ppoll`.
    pub(crate) fn sys_select(
        &self,
        t: std::sync::Arc<Task>,
        nfds: u64,
        sets: SelectSets,
        timeout: u64,
        pselect: bool,
    ) -> Result<Response, PendingSyscall> {
        if nfds > 1024 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let words = (nfds as usize).div_ceil(64);
        let nbytes = words * 8;
        let read_set = match read_fds_set(&t, sets.readfds, nbytes) {
            Ok(s) => s,
            Err(e) => return Ok(Response::ReturnErrno(e)),
        };
        let write_set = match read_fds_set(&t, sets.writefds, nbytes) {
            Ok(s) => s,
            Err(e) => return Ok(Response::ReturnErrno(e)),
        };
        // exceptfds is read (validating the pointer) but never reported on.
        if let Err(e) = read_fds_set(&t, sets.exceptfds, nbytes) {
            return Ok(Response::ReturnErrno(e));
        }
        let deadline = match select_deadline(&t, timeout, pselect) {
            Ok(d) => d,
            Err(e) => return Ok(Response::ReturnErrno(e)),
        };

        // One pollfd per watched bit, tagged with its set so revents can be
        // routed back into the right bitmap.
        let mut fds: Vec<socket::PollFd> = Vec::new();
        let mut tags: Vec<(bool, bool)> = Vec::new(); // (is_read, is_write)
        for fd in 0..nfds as usize {
            let bit = |set: &[u64]| set.get(fd / 64).is_some_and(|w| w & (1 << (fd % 64)) != 0);
            let (r, w) = (bit(&read_set), bit(&write_set));
            if !r && !w {
                continue;
            }
            let mut events = 0;
            if r {
                events |= POLLIN;
            }
            if w {
                events |= POLLOUT;
            }
            fds.push(socket::PollFd { fd: fd as i32, events, revents: 0 });
            tags.push((r, w));
        }

        match self.poll_fds_snapshot(&t, &mut fds) {
            Ok(ready) if ready > 0 || timeout_zero(&deadline) => {
                Ok(complete_select(&t, &fds, &tags, sets, nbytes))
            }
            Ok(_) => Err(PendingSyscall::Select(PendingSelect {
                task: t,
                fds,
                tags,
                sets,
                nbytes,
                deadline,
            })),
            Err(response) => Ok(response),
        }
    }

    /// Read and parse a `sockaddr_in` from the child.
    fn read_sockaddr(&self, t: &Task, addr: u64, len: u64) -> Result<SockAddrIn, i32> {
        if !(16..=128).contains(&len) {
            return Err(errno::EINVAL);
        }
        let bytes = child_mem::read(t.mem_pid(), addr, len).map_err(|e| errno_of(&e))?;
        match socket::parse_sockaddr_in(&bytes) {
            Ok(sa) => Ok(sa),
            Err(socket::SockAddrError::TooShort) => Err(errno::EINVAL),
            Err(socket::SockAddrError::UnsupportedFamily(fam)) => {
                trace!("sockaddr family {fam} -> EAFNOSUPPORT");
                Err(errno::EAFNOSUPPORT)
            }
        }
    }

    /// Tear down a socket fd's netstack state (close path).
    pub(crate) fn sock_destroy(&self, entry: SocketEntry) {
        let mut net = self.net.lock().unwrap();
        if let Some(ns) = net.as_mut() {
            match entry.kind {
                SockKind::Tcp => {
                    // Orderly FIN if we ever connected; the follow-up poll in
                    // tcp_close transmits it before we drop the socket.
                    if matches!(
                        entry.state,
                        SockState::Connected | SockState::Listening | SockState::Connecting
                    ) {
                        ns.tcp_close(entry.handle);
                    }
                    ns.remove(entry.handle);
                }
                SockKind::Udp => ns.remove(entry.handle),
            }
        }
    }
}

/// Write a completed receive into its retained guest output shape.
///
/// `recvfrom(2)` and `recvmsg(2)` report the full source-address size even
/// when the caller supplied a shorter buffer. Payload bytes have already
/// been consumed from smoltcp, matching Linux's behavior when a later user
/// memory copy faults.
fn complete_recv_output(
    t: &Task,
    output: &RecvOutput,
    data: &[u8],
    source: Option<SockAddrIn>,
) -> Response {
    match output {
        RecvOutput::Flat {
            buf,
            src,
            src_len,
            ..
        } => {
            if let Err(error) = child_mem::write(t.mem_pid(), *buf, data) {
                return Response::ReturnErrno(errno_of(&error));
            }
            if *src != 0
                && let Some(source) = source
            {
                let capacity = match child_mem::read(t.mem_pid(), *src_len, 4) {
                    Ok(bytes) => u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize,
                    Err(error) => return Response::ReturnErrno(errno_of(&error)),
                };
                let bytes = socket::serialize_sockaddr_in(&source);
                let copied = capacity.min(bytes.len());
                if let Err(error) = child_mem::write(t.mem_pid(), *src, &bytes[..copied]) {
                    return Response::ReturnErrno(errno_of(&error));
                }
                if let Err(error) =
                    child_mem::write(t.mem_pid(), *src_len, &(bytes.len() as u32).to_le_bytes())
                {
                    return Response::ReturnErrno(errno_of(&error));
                }
            }
            Response::ReturnValue(data.len() as i64)
        }
        RecvOutput::Message {
            msg,
            iovecs,
            name,
            name_len,
            ..
        } => {
            let mut offset = 0usize;
            for (base, len) in iovecs {
                if offset >= data.len() {
                    break;
                }
                let copied = (*len).min(data.len() - offset);
                if let Err(error) =
                    child_mem::write(t.mem_pid(), *base, &data[offset..offset + copied])
                {
                    return Response::ReturnErrno(errno_of(&error));
                }
                offset += copied;
            }
            if *name != 0
                && let Some(source) = source
            {
                let bytes = socket::serialize_sockaddr_in(&source);
                let copied = (*name_len).min(bytes.len());
                if let Err(error) = child_mem::write(t.mem_pid(), *name, &bytes[..copied]) {
                    return Response::ReturnErrno(errno_of(&error));
                }
                if let Err(error) =
                    child_mem::write(t.mem_pid(), *msg + 8, &(bytes.len() as u32).to_le_bytes())
                {
                    return Response::ReturnErrno(errno_of(&error));
                }
            }
            if let Err(error) = child_mem::write(t.mem_pid(), *msg + 48, &0i32.to_le_bytes()) {
                return Response::ReturnErrno(errno_of(&error));
            }
            if let Err(error) = child_mem::write(t.mem_pid(), *msg + 40, &0u64.to_le_bytes()) {
                return Response::ReturnErrno(errno_of(&error));
            }
            Response::ReturnValue(offset as i64)
        }
    }
}

/// True when the caller passed timeout 0 (poll must not sleep).
fn timeout_zero(deadline: &Option<Instant>) -> bool {
    deadline.is_some_and(|d| d <= Instant::now())
}

/// The three select fd_set pointers, grouped (NULL = not interested).
#[derive(Clone, Copy)]
pub(crate) struct SelectSets {
    /// Read-interest bitmap pointer.
    pub readfds: u64,
    /// Write-interest bitmap pointer.
    pub writefds: u64,
    /// Exception-interest bitmap pointer (validated, never reported).
    pub exceptfds: u64,
}

/// Rebuild and write select's destructive output fd sets from poll readiness.
///
/// The exception set is always cleared because Microvisor has no out-of-band
/// socket-data model.
fn complete_select(
    t: &Task,
    fds: &[socket::PollFd],
    tags: &[(bool, bool)],
    sets: SelectSets,
    nbytes: usize,
) -> Response {
    let mut out_read = vec![0u8; nbytes];
    let mut out_write = vec![0u8; nbytes];
    let out_except = vec![0u8; nbytes];
    let mut total = 0usize;
    for (fd, &(was_read, was_write)) in fds.iter().zip(tags.iter()) {
        let index = fd.fd as usize;
        let mut descriptor_ready = false;
        // Linux select treats error and hangup as readability.
        if was_read && fd.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL) != 0 {
            out_read[index / 8] |= 1 << (index % 8);
            descriptor_ready = true;
        }
        if was_write && fd.revents & POLLOUT != 0 {
            out_write[index / 8] |= 1 << (index % 8);
            descriptor_ready = true;
        }
        if descriptor_ready {
            total += 1;
        }
    }
    if sets.readfds != 0
        && let Err(error) = child_mem::write(t.mem_pid(), sets.readfds, &out_read)
    {
        return Response::ReturnErrno(errno_of(&error));
    }
    if sets.writefds != 0
        && let Err(error) = child_mem::write(t.mem_pid(), sets.writefds, &out_write)
    {
        return Response::ReturnErrno(errno_of(&error));
    }
    if sets.exceptfds != 0
        && let Err(error) = child_mem::write(t.mem_pid(), sets.exceptfds, &out_except)
    {
        return Response::ReturnErrno(errno_of(&error));
    }
    Response::ReturnValue(total as i64)
}

/// Read one select fd_set bitmap (NULL → empty).
fn read_fds_set(t: &Task, ptr: u64, nbytes: usize) -> Result<Vec<u64>, i32> {
    let mut set = vec![0u64; nbytes / 8];
    if ptr == 0 {
        return Ok(set);
    }
    let bytes = child_mem::read(t.mem_pid(), ptr, nbytes as u64).map_err(|e| errno_of(&e))?;
    for (i, chunk) in bytes.chunks_exact(8).enumerate() {
        set[i] = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    Ok(set)
}

/// Compute the select deadline from a timeval (`select`) or timespec
/// (`pselect6`) pointer; NULL means "block forever".
fn select_deadline(t: &Task, ptr: u64, pselect: bool) -> Result<Option<Instant>, i32> {
    if ptr == 0 {
        return Ok(None);
    }
    let b = child_mem::read(t.mem_pid(), ptr, 16).map_err(|e| errno_of(&e))?;
    let sec = i64::from_le_bytes(b[0..8].try_into().unwrap());
    let frac = i64::from_le_bytes(b[8..16].try_into().unwrap());
    if sec < 0 || frac < 0 {
        return Err(errno::EINVAL);
    }
    let dur = if pselect {
        if frac >= 1_000_000_000 {
            return Err(errno::EINVAL);
        }
        Duration::new(sec as u64, frac as u32)
    } else {
        if frac >= 1_000_000 {
            return Err(errno::EINVAL);
        }
        Duration::new(sec as u64, (frac as u32) * 1000)
    };
    Ok(Some(Instant::now() + dur))
}

/// errno passthrough helper (same rule as handlers.rs).
fn errno_of(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(errno::EINVAL)
}
