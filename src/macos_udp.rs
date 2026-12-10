#[cfg(target_os = "macos")]
use std::cell::RefCell;
use std::fmt;
#[cfg(target_os = "macos")]
use std::future::Future;
use std::io::{self, IoSliceMut};
#[cfg(target_os = "macos")]
use std::mem;
#[cfg(target_os = "macos")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::net::{SocketAddr, UdpSocket};
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::pin::Pin;
#[cfg(target_os = "macos")]
use std::ptr;
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "macos")]
use std::task::ready;
use std::task::{Context, Poll};

#[cfg(target_os = "macos")]
use pin_project_lite::pin_project;
use quinn::{AsyncUdpSocket, UdpPoller};
#[cfg(target_os = "macos")]
use quinn_udp::EcnCodepoint;
use quinn_udp::{RecvMeta, Transmit};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
#[cfg(target_os = "macos")]
use tokio::io::Interest;
#[cfg(target_os = "macos")]
use tokio::io::unix::AsyncFd;

/// Maximum datagrams batched into a single macOS sendmsg_x / recvmsg_x syscall.
pub const MAX_BATCH_SIZE: usize = 64;

/// Control message buffer size (aligned to 8 bytes, matches quinn-udp).
#[cfg(target_os = "macos")]
const CMSG_LEN: usize = 88;

/// Target socket buffer sizes in descending preference (8 MiB = kern.ipc.maxsockbuf on macOS).
const BUFFER_SIZE_LADDER: [usize; 4] = [
    8 * 1024 * 1024,
    7 * 1024 * 1024,
    4 * 1024 * 1024,
    2 * 1024 * 1024,
];

/// Darwin private `struct msghdr_x` layout from XNU `bsd/sys/socket_private.h`.
/// Verified on ARM64 macOS 26.6.2 (Darwin 25.6.0): size = 56, align = 8,
/// first 48 bytes identical to `libc::msghdr`.
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Copy, Clone)]
#[allow(non_camel_case_types)]
pub struct msghdr_x {
    pub msg_name: *mut libc::c_void,
    pub msg_namelen: libc::socklen_t,
    pub msg_iov: *mut libc::iovec,
    pub msg_iovlen: libc::c_int,
    pub msg_control: *mut libc::c_void,
    pub msg_controllen: libc::socklen_t,
    pub msg_flags: libc::c_int,
    pub msg_datalen: usize,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    /// Darwin batched datagram send syscall (`_sendmsg_x` in libsystem_kernel).
    /// Returns number of messages sent (`0..=cnt`) or `-1` with errno set.
    pub fn sendmsg_x(
        s: libc::c_int,
        msgp: *const msghdr_x,
        cnt: libc::c_uint,
        flags: libc::c_int,
    ) -> isize;

    /// Darwin batched datagram receive syscall (`_recvmsg_x` in libsystem_kernel).
    /// Returns number of messages received (`0..=cnt`) or `-1` with errno set.
    pub fn recvmsg_x(
        s: libc::c_int,
        msgp: *mut msghdr_x,
        cnt: libc::c_uint,
        flags: libc::c_int,
    ) -> isize;
}

#[cfg(target_os = "macos")]
#[repr(C, align(8))]
#[derive(Copy, Clone)]
struct AlignedCmsg([u8; CMSG_LEN]);

#[cfg(target_os = "macos")]
const _: () = {
    assert!(mem::align_of::<AlignedCmsg>() >= mem::align_of::<libc::cmsghdr>());
    assert!(mem::size_of::<msghdr_x>() == 56);
    assert!(mem::align_of::<msghdr_x>() == 8);
    assert!(mem::size_of::<IoSliceMut<'_>>() == mem::size_of::<libc::iovec>());
    assert!(mem::align_of::<IoSliceMut<'_>>() == mem::align_of::<libc::iovec>());
};

#[cfg(target_os = "macos")]
struct SendBatchScratch {
    hdrs: [msghdr_x; MAX_BATCH_SIZE],
    iovs: [libc::iovec; MAX_BATCH_SIZE],
    ctrls: [AlignedCmsg; MAX_BATCH_SIZE],
    addrs: [libc::sockaddr_storage; MAX_BATCH_SIZE],
}

#[cfg(target_os = "macos")]
impl SendBatchScratch {
    fn new_zeroed() -> Self {
        // SAFETY: All fields are plain C POD structs / byte arrays where all-zero is valid.
        unsafe { mem::zeroed() }
    }
}

#[cfg(target_os = "macos")]
struct RecvBatchScratch {
    hdrs: [msghdr_x; MAX_BATCH_SIZE],
    names: [libc::sockaddr_storage; MAX_BATCH_SIZE],
    ctrls: [AlignedCmsg; MAX_BATCH_SIZE],
}

#[cfg(target_os = "macos")]
impl RecvBatchScratch {
    fn new_zeroed() -> Self {
        // SAFETY: All fields are plain C POD structs / byte arrays where all-zero is valid.
        unsafe { mem::zeroed() }
    }
}

#[cfg(target_os = "macos")]
thread_local! {
    static SEND_SCRATCH: RefCell<SendBatchScratch> = RefCell::new(SendBatchScratch::new_zeroed());
    static RECV_SCRATCH: RefCell<RecvBatchScratch> = RefCell::new(RecvBatchScratch::new_zeroed());
}

/// Atomic counters proving real multi-datagram batching per syscall.
#[derive(Debug, Default)]
pub struct UdpTransportStats {
    pub datagrams_sent: AtomicU64,
    pub sendmsg_x_calls: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub datagrams_received: AtomicU64,
    pub recvmsg_x_calls: AtomicU64,
    pub bytes_received: AtomicU64,
    pub send_would_block: AtomicU64,
    pub multi_datagram_sends: AtomicU64,
    pub max_send_batch: AtomicU64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct UdpStatsSnapshot {
    pub datagrams_sent: u64,
    pub sendmsg_x_calls: u64,
    pub bytes_sent: u64,
    pub datagrams_received: u64,
    pub recvmsg_x_calls: u64,
    pub bytes_received: u64,
    pub send_would_block: u64,
    pub multi_datagram_sends: u64,
    pub max_send_batch: u64,
}

impl UdpTransportStats {
    pub fn snapshot(&self) -> UdpStatsSnapshot {
        UdpStatsSnapshot {
            datagrams_sent: self.datagrams_sent.load(Ordering::Relaxed),
            sendmsg_x_calls: self.sendmsg_x_calls.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            datagrams_received: self.datagrams_received.load(Ordering::Relaxed),
            recvmsg_x_calls: self.recvmsg_x_calls.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            send_would_block: self.send_would_block.load(Ordering::Relaxed),
            multi_datagram_sends: self.multi_datagram_sends.load(Ordering::Relaxed),
            max_send_batch: self.max_send_batch.load(Ordering::Relaxed),
        }
    }

    pub fn reset(&self) {
        self.datagrams_sent.store(0, Ordering::Relaxed);
        self.sendmsg_x_calls.store(0, Ordering::Relaxed);
        self.bytes_sent.store(0, Ordering::Relaxed);
        self.datagrams_received.store(0, Ordering::Relaxed);
        self.recvmsg_x_calls.store(0, Ordering::Relaxed);
        self.bytes_received.store(0, Ordering::Relaxed);
        self.send_would_block.store(0, Ordering::Relaxed);
        self.multi_datagram_sends.store(0, Ordering::Relaxed);
        self.max_send_batch.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn record_send(&self, datagrams: u64, bytes: u64) {
        self.sendmsg_x_calls.fetch_add(1, Ordering::Relaxed);
        self.datagrams_sent.fetch_add(datagrams, Ordering::Relaxed);
        self.bytes_sent.fetch_add(bytes, Ordering::Relaxed);
        if datagrams > 1 {
            self.multi_datagram_sends.fetch_add(1, Ordering::Relaxed);
        }
        self.max_send_batch.fetch_max(datagrams, Ordering::Relaxed);
    }

    #[inline]
    fn record_recv(&self, datagrams: u64, bytes: u64) {
        self.recvmsg_x_calls.fetch_add(1, Ordering::Relaxed);
        self.datagrams_received
            .fetch_add(datagrams, Ordering::Relaxed);
        self.bytes_received.fetch_add(bytes, Ordering::Relaxed);
    }
}

impl UdpStatsSnapshot {
    pub fn datagrams_per_syscall(&self) -> f64 {
        if self.sendmsg_x_calls == 0 {
            0.0
        } else {
            self.datagrams_sent as f64 / self.sendmsg_x_calls as f64
        }
    }

    pub fn recv_datagrams_per_syscall(&self) -> f64 {
        if self.recvmsg_x_calls == 0 {
            0.0
        } else {
            self.datagrams_received as f64 / self.recvmsg_x_calls as f64
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.datagrams_sent += other.datagrams_sent;
        self.sendmsg_x_calls += other.sendmsg_x_calls;
        self.bytes_sent += other.bytes_sent;
        self.datagrams_received += other.datagrams_received;
        self.recvmsg_x_calls += other.recvmsg_x_calls;
        self.bytes_received += other.bytes_received;
        self.send_would_block += other.send_would_block;
        self.multi_datagram_sends += other.multi_datagram_sends;
        self.max_send_batch = self.max_send_batch.max(other.max_send_batch);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SocketTuningInfo {
    pub sndbuf: usize,
    pub rcvbuf: usize,
    pub may_fragment: bool,
    pub nosigpipe: bool,
}

/// Custom macOS `quinn::AsyncUdpSocket` backed by Darwin `sendmsg_x`/`recvmsg_x`,
/// kqueue (`tokio::io::unix::AsyncFd`), 8 MiB socket buffers, and zero-lock
/// thread-local batch scratch buffers.
#[cfg(target_os = "macos")]
pub struct MacOsBatchUdpSocket {
    io: AsyncFd<UdpSocket>,
    local_addr: SocketAddr,
    may_fragment: bool,
    tuning: SocketTuningInfo,
    skip_ipv4_tos: AtomicBool,
    stats: Arc<UdpTransportStats>,
}

#[cfg(target_os = "macos")]
impl fmt::Debug for MacOsBatchUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacOsBatchUdpSocket")
            .field("local_addr", &self.local_addr)
            .field("tuning", &self.tuning)
            .finish()
    }
}

#[cfg(target_os = "macos")]
impl MacOsBatchUdpSocket {
    /// Create, tune, bind, and register a macOS batched UDP socket on the active Tokio kqueue reactor.
    pub fn bind(addr: SocketAddr) -> io::Result<Arc<Self>> {
        let (std_sock, tuning) = create_tuned_std_udp_socket(addr)?;
        let local_addr = std_sock.local_addr()?;
        // SAFETY: `std::net::UdpSocket` owns a valid open file descriptor that remains
        // open and invariant for the entire lifetime of the `AsyncFd`.
        let io = unsafe { AsyncFd::register(std_sock) }.map_err(|e| e.into_parts().1)?;
        Ok(Arc::new(Self {
            io,
            local_addr,
            may_fragment: tuning.may_fragment,
            tuning,
            skip_ipv4_tos: AtomicBool::new(false),
            stats: Arc::new(UdpTransportStats::default()),
        }))
    }

    pub fn stats(&self) -> &Arc<UdpTransportStats> {
        &self.stats
    }

    pub fn tuning(&self) -> SocketTuningInfo {
        self.tuning
    }

    pub fn bound_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn raw_fd(&self) -> libc::c_int {
        self.io.get_ref().as_raw_fd()
    }

    /// Direct batched UDP send via Darwin `sendmsg_x` (up to `MAX_BATCH_SIZE` datagrams per syscall).
    /// Used both internally and by the direct `sendmsg_x` vs `sendmsg` syscall benchmark.
    pub fn send_datagrams_batch_x(&self, dest: SocketAddr, payloads: &[&[u8]]) -> io::Result<usize> {
        if payloads.is_empty() {
            return Ok(0);
        }
        let fd = self.raw_fd();
        let mut total_sent = 0usize;
        let mut offset = 0usize;

        while offset < payloads.len() {
            let chunk = &payloads[offset..(offset + MAX_BATCH_SIZE).min(payloads.len())];
            let sent = SEND_SCRATCH.with(|cell| -> io::Result<usize> {
                // Single RefMut deref upfront to avoid re-borrowing the whole struct
                // after raw pointers into its fields are taken (Stacked Borrows soundness).
                let mut guard = cell.borrow_mut();
                let scratch = &mut *guard;

                // Phase 1: Initialize destination address and all iovecs before taking base pointers.
                let addr_len = write_sockaddr(dest, &mut scratch.addrs[0]);
                for (i, payload) in chunk.iter().enumerate() {
                    scratch.iovs[i] = libc::iovec {
                        iov_base: payload.as_ptr() as *mut libc::c_void,
                        iov_len: payload.len(),
                    };
                }

                // Phase 2: Take raw base pointers once and populate hdrs via pointer arithmetic
                // without re-borrowing `scratch.addrs` or `scratch.iovs`.
                let addr_ptr = scratch.addrs.as_ptr() as *mut libc::c_void;
                let iovs_ptr = scratch.iovs.as_mut_ptr();
                for (i, payload) in chunk.iter().enumerate() {
                    scratch.hdrs[i] = msghdr_x {
                        msg_name: addr_ptr,
                        msg_namelen: addr_len,
                        msg_iov: unsafe { iovs_ptr.add(i) },
                        msg_iovlen: 1,
                        msg_control: ptr::null_mut(),
                        msg_controllen: 0,
                        msg_flags: 0,
                        msg_datalen: payload.len(),
                    };
                }

                // Phase 3: Execute sendmsg_x using only hdrs_ptr (zero re-borrows of scratch).
                let hdrs_ptr = scratch.hdrs.as_ptr();
                let mut sent_in_chunk = 0usize;
                while sent_in_chunk < chunk.len() {
                    let remaining = chunk.len() - sent_in_chunk;
                    // SAFETY: hdrs_ptr.add(sent_in_chunk) points to `remaining` initialized
                    // msghdr_x entries whose addr/iov pointers remain live and unaliased.
                    let rc = unsafe {
                        sendmsg_x(fd, hdrs_ptr.add(sent_in_chunk), remaining as libc::c_uint, 0)
                    };
                    if rc >= 0 {
                        let n = rc as usize;
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "sendmsg_x returned 0",
                            ));
                        }
                        let bytes: u64 = chunk[sent_in_chunk..sent_in_chunk + n]
                            .iter()
                            .map(|p| p.len() as u64)
                            .sum();
                        self.stats.record_send(n as u64, bytes);
                        sent_in_chunk += n;
                    } else {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if err.kind() == io::ErrorKind::WouldBlock {
                            self.stats.send_would_block.fetch_add(1, Ordering::Relaxed);
                            if sent_in_chunk > 0 {
                                break;
                            }
                        }
                        return Err(err);
                    }
                }
                Ok(sent_in_chunk)
            })?;

            total_sent += sent;
            offset += sent;
            if sent < chunk.len() {
                break;
            }
        }
        Ok(total_sent)
    }

    /// Baseline single-datagram send via POSIX `sendmsg` (1 syscall per datagram),
    /// provided for direct apples-to-apples benchmarking against `sendmsg_x`.
    pub fn send_datagrams_single_sendmsg(
        &self,
        dest: SocketAddr,
        payloads: &[&[u8]],
    ) -> io::Result<(usize, u64)> {
        let fd = self.raw_fd();
        let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let addr_len = write_sockaddr(dest, &mut storage);
        let addr_ptr = (&storage as *const libc::sockaddr_storage) as *mut libc::c_void;

        let mut sent = 0usize;
        let mut syscalls = 0u64;

        for payload in payloads {
            let mut iov = libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            };
            let hdr = libc::msghdr {
                msg_name: addr_ptr,
                msg_namelen: addr_len,
                msg_iov: &mut iov as *mut libc::iovec,
                msg_iovlen: 1,
                msg_control: ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            };
            loop {
                syscalls += 1;
                // SAFETY: hdr and its iov/name point to valid stack data for the call duration.
                let rc = unsafe { libc::sendmsg(fd, &hdr, 0) };
                if rc >= 0 {
                    sent += 1;
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok((sent, syscalls));
                }
                return Err(err);
            }
        }
        Ok((sent, syscalls))
    }

    /// Perform one non-blocking `recvmsg_x` syscall into caller-provided buffers.
    pub fn recv_batch_x(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        let max_count = bufs.len().min(meta.len()).min(MAX_BATCH_SIZE);
        if max_count == 0 {
            return Ok(0);
        }
        let fd = self.raw_fd();

        RECV_SCRATCH.with(|cell| {
            // Single RefMut deref upfront so field pointers stay valid through recvmsg_x.
            let mut guard = cell.borrow_mut();
            let scratch = &mut *guard;
            let namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;

            // Phase 1: Capture buffer lengths and zero-fill control buffers before taking pointers.
            // Critical Darwin quirk: recvmsg_x does NOT overwrite msg_controllen,
            // so control buffers MUST be zero-filled before each call.
            let mut buf_lens = [0usize; MAX_BATCH_SIZE];
            for i in 0..max_count {
                buf_lens[i] = bufs[i].len();
                scratch.ctrls[i].0.fill(0);
            }

            // Phase 2: Take raw base pointers once and populate hdrs without re-borrowing
            // `bufs`, `scratch.names`, or `scratch.ctrls` until after recvmsg_x returns.
            let names_ptr = scratch.names.as_mut_ptr();
            let ctrls_ptr = scratch.ctrls.as_mut_ptr();
            let iovs_ptr = bufs.as_mut_ptr() as *mut libc::iovec;

            for (i, &buf_len) in buf_lens.iter().enumerate().take(max_count) {
                scratch.hdrs[i] = msghdr_x {
                    msg_name: unsafe { names_ptr.add(i) } as *mut libc::c_void,
                    msg_namelen: namelen,
                    msg_iov: unsafe { iovs_ptr.add(i) },
                    msg_iovlen: 1,
                    // AlignedCmsg is repr(C) wrapping [u8; CMSG_LEN], so pointer matches byte 0.
                    msg_control: unsafe { ctrls_ptr.add(i) } as *mut libc::c_void,
                    msg_controllen: CMSG_LEN as libc::socklen_t,
                    msg_flags: 0,
                    msg_datalen: buf_len,
                };
            }

            // Phase 3: Execute recvmsg_x using only hdrs_ptr.
            let hdrs_ptr = scratch.hdrs.as_mut_ptr();
            let count = loop {
                // SAFETY: hdrs_ptr points to `max_count` initialized msghdr_x entries whose
                // names/iovs/ctrls base pointers are valid and unaliased for the syscall.
                let rc = unsafe { recvmsg_x(fd, hdrs_ptr, max_count as libc::c_uint, 0) };
                if rc >= 0 {
                    break (rc as usize).min(max_count);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            };

            // Phase 4: Syscall complete; safe to read scratch fields and clamp msg_datalen.
            let mut total_bytes = 0u64;
            for (i, slot) in meta.iter_mut().enumerate().take(count) {
                let len = scratch.hdrs[i].msg_datalen.min(buf_lens[i]);
                total_bytes += len as u64;
                *slot = decode_recv_meta(&scratch.names[i], &scratch.hdrs[i], len);
            }
            if count > 0 {
                self.stats.record_recv(count as u64, total_bytes);
            }
            Ok(count)
        })
    }

    fn send_transmit_raw(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.contents.is_empty() {
            return Ok(());
        }
        let fd = self.raw_fd();
        let seg_size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        let skip_v4_tos = self.skip_ipv4_tos.load(Ordering::Relaxed);

        SEND_SCRATCH.with(|cell| {
            // Single RefMut deref upfront so field raw pointers are never invalidated.
            let mut guard = cell.borrow_mut();
            let scratch = &mut *guard;

            // Phase 1: Populate shared destination address and optional cmsg once.
            let addr_len = write_sockaddr(transmit.destination, &mut scratch.addrs[0]);
            let mut has_cmsg = false;
            let mut cmsg_len: libc::socklen_t = 0;
            if transmit.ecn.is_some() || transmit.src_ip.is_some() {
                cmsg_len = encode_send_cmsg(transmit, &mut scratch.ctrls[0], skip_v4_tos);
                has_cmsg = cmsg_len > 0;
            }

            let addr_ptr = scratch.addrs.as_ptr() as *mut libc::c_void;
            let ctrl_ptr = if has_cmsg {
                scratch.ctrls.as_mut_ptr() as *mut libc::c_void
            } else {
                ptr::null_mut()
            };

            let mut total_sent = 0usize;
            let mut chunks = transmit.contents.chunks(seg_size).peekable();
            while chunks.peek().is_some() {
                // Phase 2a: Write all iovecs for this batch before taking `iovs_ptr`.
                let mut cnt = 0usize;
                let mut chunk_lens = [0usize; MAX_BATCH_SIZE];
                while cnt < MAX_BATCH_SIZE {
                    let Some(chunk) = chunks.next() else {
                        break;
                    };
                    chunk_lens[cnt] = chunk.len();
                    scratch.iovs[cnt] = libc::iovec {
                        iov_base: chunk.as_ptr() as *mut libc::c_void,
                        iov_len: chunk.len(),
                    };
                    cnt += 1;
                }

                // Phase 2b: Take `iovs_ptr` once and populate hdrs without re-borrowing iovs/addrs/ctrls.
                let iovs_ptr = scratch.iovs.as_mut_ptr();
                let active_ctrl_ptr = if has_cmsg { ctrl_ptr } else { ptr::null_mut() };
                let active_cmsg_len = if has_cmsg { cmsg_len } else { 0 };
                for (i, &len) in chunk_lens.iter().enumerate().take(cnt) {
                    scratch.hdrs[i] = msghdr_x {
                        msg_name: addr_ptr,
                        msg_namelen: addr_len,
                        msg_iov: unsafe { iovs_ptr.add(i) },
                        msg_iovlen: 1,
                        msg_control: active_ctrl_ptr,
                        msg_controllen: active_cmsg_len,
                        msg_flags: 0,
                        msg_datalen: len,
                    };
                }

                // Phase 3: Submit batch via sendmsg_x.
                let mut sent = 0usize;
                while sent < cnt {
                    let remaining = cnt - sent;
                    let hdr_ptr = unsafe { scratch.hdrs.as_ptr().add(sent) };
                    // SAFETY: hdr_ptr points to `remaining` initialized msghdr_x entries whose
                    // addr/ctrl/iov pointers remain live and unaliased through the syscall.
                    let rc = unsafe { sendmsg_x(fd, hdr_ptr, remaining as libc::c_uint, 0) };
                    if rc >= 0 {
                        let n = rc as usize;
                        if n == 0 {
                            self.stats.send_would_block.fetch_add(1, Ordering::Relaxed);
                            if total_sent == 0 {
                                return Err(io::Error::new(
                                    io::ErrorKind::WouldBlock,
                                    "sendmsg_x returned 0",
                                ));
                            }
                            return Ok(());
                        }
                        let bytes: u64 = chunk_lens[sent..sent + n]
                            .iter()
                            .map(|&l| l as u64)
                            .sum();
                        self.stats.record_send(n as u64, bytes);
                        sent += n;
                        total_sent += n;
                    } else {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if err.raw_os_error() == Some(libc::EINVAL) && has_cmsg && !skip_v4_tos {
                            self.skip_ipv4_tos.store(true, Ordering::Relaxed);
                            for h in &mut scratch.hdrs[sent..cnt] {
                                h.msg_control = ptr::null_mut();
                                h.msg_controllen = 0;
                            }
                            has_cmsg = false;
                            continue;
                        }
                        if err.raw_os_error() == Some(libc::EMSGSIZE) {
                            // Normal PMTU probe drop (e.g. VPN/utun interfaces with MTU < 1452).
                            // Match quinn-udp: swallow EMSGSIZE so QUIC MTUD converges cleanly
                            // instead of tearing down the connection.
                            return Ok(());
                        }
                        if err.raw_os_error() == Some(libc::ENOBUFS) {
                            // macOS BSD UDP sockets return ENOBUFS under extreme burst queue pressure.
                            // Treat as transient UDP drop so QUIC congestion control recovers.
                            self.stats.send_would_block.fetch_add(1, Ordering::Relaxed);
                            return Ok(());
                        }
                        if err.kind() == io::ErrorKind::WouldBlock {
                            self.stats.send_would_block.fetch_add(1, Ordering::Relaxed);
                            if total_sent > 0 {
                                // Tail dropped on UDP backpressure; QUIC loss recovery handles it.
                                return Ok(());
                            }
                        }
                        return Err(err);
                    }
                }
            }
            Ok(())
        })
    }
}

#[cfg(target_os = "macos")]
pin_project! {
    /// Zero-allocation-on-WouldBlock, multi-waiter-safe `UdpPoller` backed by `AsyncFd::writable()`.
    /// Stores the concrete wait future inline inside the pinned poller (no per-poll heap boxing,
    /// and avoids `AsyncFd::poll_write_ready`'s single-waker overwrite across concurrent connections).
    struct MacOsUdpPoller<MakeFut, Fut> {
        make_fut: MakeFut,
        #[pin]
        fut: Option<Fut>,
    }
}

#[cfg(target_os = "macos")]
impl<MakeFut, Fut> fmt::Debug for MacOsUdpPoller<MakeFut, Fut> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacOsUdpPoller").finish_non_exhaustive()
    }
}

#[cfg(target_os = "macos")]
impl<MakeFut, Fut> UdpPoller for MacOsUdpPoller<MakeFut, Fut>
where
    MakeFut: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = io::Result<()>> + Send + Sync + 'static,
{
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self.project();
        if this.fut.is_none() {
            this.fut.set(Some((this.make_fut)()));
        }
        let res = this.fut.as_mut().as_pin_mut().unwrap().poll(cx);
        if res.is_ready() {
            this.fut.set(None);
        }
        res
    }
}

#[cfg(target_os = "macos")]
impl AsyncUdpSocket for MacOsBatchUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MacOsUdpPoller {
            make_fut: move || {
                let socket = self.clone();
                async move {
                    let _guard = socket.io.writable().await?;
                    Ok(())
                }
            },
            fut: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.io
            .try_io(Interest::WRITABLE, |_sock| self.send_transmit_raw(transmit))
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = ready!(self.io.poll_read_ready(cx))?;
            match guard.try_io(|_sock| self.recv_batch_x(bufs, meta)) {
                Ok(result) => return Poll::Ready(result),
                Err(_would_block) => continue,
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        MAX_BATCH_SIZE
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.may_fragment
    }
}

/// Cross-platform standard-UDP fallback backed by `quinn`'s portable `TokioRuntime`
/// `quinn-udp` socket (which uses `sendmmsg`/`recvmmsg` + GSO on Linux) and standard
/// `std::net::UdpSocket` datagram I/O with zero Darwin syscalls.
#[cfg(any(not(target_os = "macos"), test))]
mod portable {
    use super::*;
    use quinn::{Runtime, TokioRuntime};

    pub struct StandardUdpSocket {
        inner: Arc<dyn AsyncUdpSocket>,
        raw_sock: UdpSocket,
        local_addr: SocketAddr,
        tuning: SocketTuningInfo,
        stats: Arc<UdpTransportStats>,
    }

    impl fmt::Debug for StandardUdpSocket {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("StandardUdpSocket")
                .field("local_addr", &self.local_addr)
                .field("tuning", &self.tuning)
                .finish()
        }
    }

    impl StandardUdpSocket {
        pub fn bind(addr: SocketAddr) -> io::Result<Arc<Self>> {
            let (std_sock, mut tuning) = create_tuned_std_udp_socket(addr)?;
            let local_addr = std_sock.local_addr()?;
            let raw_sock = std_sock.try_clone()?;
            let inner = TokioRuntime.wrap_udp_socket(std_sock)?;
            tuning.may_fragment = inner.may_fragment();
            Ok(Arc::new(Self {
                inner,
                raw_sock,
                local_addr,
                tuning,
                stats: Arc::new(UdpTransportStats::default()),
            }))
        }

        pub fn stats(&self) -> &Arc<UdpTransportStats> {
            &self.stats
        }

        pub fn tuning(&self) -> SocketTuningInfo {
            self.tuning
        }

        pub fn bound_addr(&self) -> SocketAddr {
            self.local_addr
        }

        pub fn send_datagrams_batch_x(
            &self,
            dest: SocketAddr,
            payloads: &[&[u8]],
        ) -> io::Result<usize> {
            if payloads.is_empty() {
                return Ok(0);
            }
            let mut sent = 0usize;
            for payload in payloads {
                loop {
                    match self.raw_sock.send_to(payload, dest) {
                        Ok(bytes) => {
                            self.stats.record_send(1, bytes as u64);
                            sent += 1;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            self.stats.send_would_block.fetch_add(1, Ordering::Relaxed);
                            if sent > 0 {
                                return Ok(sent);
                            }
                            return Err(err);
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            Ok(sent)
        }

        pub fn send_datagrams_single_sendmsg(
            &self,
            dest: SocketAddr,
            payloads: &[&[u8]],
        ) -> io::Result<(usize, u64)> {
            let mut sent = 0usize;
            let mut syscalls = 0u64;
            for payload in payloads {
                loop {
                    syscalls += 1;
                    match self.raw_sock.send_to(payload, dest) {
                        Ok(_) => {
                            sent += 1;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            return Ok((sent, syscalls));
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            Ok((sent, syscalls))
        }

        pub fn recv_batch_x(
            &self,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> io::Result<usize> {
            let max_count = bufs.len().min(meta.len()).min(MAX_BATCH_SIZE);
            if max_count == 0 {
                return Ok(0);
            }
            let mut count = 0usize;
            let mut total_bytes = 0u64;
            while count < max_count {
                match self.raw_sock.recv_from(&mut bufs[count]) {
                    Ok((len, addr)) => {
                        meta[count] = RecvMeta {
                            addr,
                            len,
                            stride: len,
                            ecn: None,
                            dst_ip: None,
                        };
                        total_bytes += len as u64;
                        count += 1;
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        if count > 0 {
                            break;
                        }
                        return Err(err);
                    }
                    Err(err) => {
                        if count > 0 {
                            break;
                        }
                        return Err(err);
                    }
                }
            }
            if count > 0 {
                self.stats.record_recv(count as u64, total_bytes);
            }
            Ok(count)
        }
    }

    impl AsyncUdpSocket for StandardUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            self.inner.clone().create_io_poller()
        }

        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            match self.inner.try_send(transmit) {
                Ok(()) => {
                    if !transmit.contents.is_empty() {
                        let seg_size = transmit
                            .segment_size
                            .unwrap_or(transmit.contents.len())
                            .max(1);
                        let datagrams = transmit.contents.len().div_ceil(seg_size).max(1) as u64;
                        self.stats
                            .record_send(datagrams, transmit.contents.len() as u64);
                    }
                    Ok(())
                }
                Err(err) => {
                    if err.kind() == io::ErrorKind::WouldBlock {
                        self.stats.send_would_block.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err)
                }
            }
        }

        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let res = self.inner.poll_recv(cx, bufs, meta);
            if let Poll::Ready(Ok(n)) = &res
                && *n > 0
            {
                let bytes: u64 = meta.iter().take(*n).map(|m| m.len as u64).sum();
                self.stats.record_recv(*n as u64, bytes);
            }
            res
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        fn max_transmit_segments(&self) -> usize {
            self.inner.max_transmit_segments()
        }

        fn max_receive_segments(&self) -> usize {
            self.inner.max_receive_segments()
        }

        fn may_fragment(&self) -> bool {
            self.inner.may_fragment()
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub use portable::StandardUdpSocket as MacOsBatchUdpSocket;

/// Create and tune a non-blocking UDP socket with:
/// - `SO_REUSEADDR`
/// - `SO_SNDBUF` & `SO_RCVBUF` up to 8 MiB
/// - On macOS: `SO_NOSIGPIPE`, `IP_DONTFRAG`/`IPV6_DONTFRAG`, `IP_RECVTOS`, `IP_RECVDSTADDR`
pub fn create_tuned_std_udp_socket(addr: SocketAddr) -> io::Result<(UdpSocket, SocketTuningInfo)> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;

    for &size in &BUFFER_SIZE_LADDER {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
    for &size in &BUFFER_SIZE_LADDER {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }

    let sndbuf = sock.send_buffer_size().unwrap_or(0);
    let rcvbuf = sock.recv_buffer_size().unwrap_or(0);

    #[cfg(target_os = "macos")]
    let (nosigpipe, may_fragment) = {
        let fd = sock.as_raw_fd();
        let nosigpipe = set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1).is_ok();
        let mut may_fragment = false;
        match addr {
            SocketAddr::V4(_) => {
                if set_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_DONTFRAG, 1).is_err() {
                    may_fragment = true;
                }
                let _ = set_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_RECVTOS, 1);
                let _ = set_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, 1);
            }
            SocketAddr::V6(_) => {
                if set_sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1).is_err() {
                    may_fragment = true;
                }
                let _ = set_sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1);
                let _ = set_sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
                if !sock.only_v6().unwrap_or(true) {
                    let _ = set_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_DONTFRAG, 1);
                    let _ = set_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_RECVTOS, 1);
                    let _ = set_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, 1);
                }
            }
        }
        (nosigpipe, may_fragment)
    };

    #[cfg(not(target_os = "macos"))]
    let (nosigpipe, may_fragment) = (false, true);

    sock.bind(&SockAddr::from(addr))?;
    let std_sock: UdpSocket = sock.into();
    Ok((
        std_sock,
        SocketTuningInfo {
            sndbuf,
            rcvbuf,
            may_fragment,
            nosigpipe,
        },
    ))
}

#[cfg(target_os = "macos")]
fn set_sockopt_int(
    fd: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `value` is a valid c_int on the stack for the duration of setsockopt.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int) as *const libc::c_void,
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
#[inline]
fn write_sockaddr(addr: SocketAddr, storage: &mut libc::sockaddr_storage) -> libc::socklen_t {
    match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_len: mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_in fits in sockaddr_storage with compatible alignment.
            unsafe {
                ptr::write(storage as *mut _ as *mut libc::sockaddr_in, sin);
            }
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_len: mem::size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: sockaddr_in6 fits in sockaddr_storage with compatible alignment.
            unsafe {
                ptr::write(storage as *mut _ as *mut libc::sockaddr_in6, sin6);
            }
            mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

#[cfg(target_os = "macos")]
fn encode_send_cmsg(
    transmit: &Transmit<'_>,
    buf: &mut AlignedCmsg,
    skip_ipv4_tos: bool,
) -> libc::socklen_t {
    buf.0.fill(0);
    let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
    hdr.msg_control = buf.0.as_mut_ptr() as *mut libc::c_void;
    hdr.msg_controllen = CMSG_LEN as libc::socklen_t;

    let mut cur = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
    let mut total_len = 0usize;

    let mut push_cmsg = |level: libc::c_int, ty: libc::c_int, data: &[u8]| {
        if cur.is_null() {
            return;
        }
        let space = unsafe { libc::CMSG_SPACE(data.len() as libc::c_uint) as usize };
        if total_len + space > CMSG_LEN {
            return;
        }
        unsafe {
            (*cur).cmsg_level = level;
            (*cur).cmsg_type = ty;
            (*cur).cmsg_len = libc::CMSG_LEN(data.len() as libc::c_uint) as libc::socklen_t;
            let dst = libc::CMSG_DATA(cur);
            ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
            total_len += space;
            cur = libc::CMSG_NXTHDR(&hdr, cur);
        }
    };

    if let Some(ecn) = transmit.ecn {
        let val: libc::c_int = ecn as libc::c_int;
        let is_ipv4 = transmit.destination.is_ipv4()
            || matches!(transmit.destination.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        if is_ipv4 {
            if !skip_ipv4_tos {
                push_cmsg(libc::IPPROTO_IP, libc::IP_TOS, &val.to_ne_bytes());
            }
        } else {
            push_cmsg(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &val.to_ne_bytes());
        }
    }

    if let Some(src_ip) = transmit.src_ip {
        match src_ip {
            IpAddr::V4(v4) => {
                let in_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                };
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&in_addr as *const libc::in_addr) as *const u8,
                        mem::size_of::<libc::in_addr>(),
                    )
                };
                push_cmsg(libc::IPPROTO_IP, libc::IP_RECVDSTADDR, bytes);
            }
            IpAddr::V6(v6) => {
                let pktinfo = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                    ipi6_ifindex: 0,
                };
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&pktinfo as *const libc::in6_pktinfo) as *const u8,
                        mem::size_of::<libc::in6_pktinfo>(),
                    )
                };
                push_cmsg(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, bytes);
            }
        }
    }

    total_len as libc::socklen_t
}

#[cfg(target_os = "macos")]
fn decode_recv_meta(
    name: &libc::sockaddr_storage,
    hdr_x: &msghdr_x,
    len: usize,
) -> RecvMeta {
    let mut ecn_bits: u8 = 0;
    let mut dst_ip: Option<IpAddr> = None;

    // Copy control pointers into a standard libc::msghdr to avoid any struct-aliasing UB.
    if !hdr_x.msg_control.is_null() && hdr_x.msg_controllen > 0 {
        let mut std_hdr: libc::msghdr = unsafe { mem::zeroed() };
        std_hdr.msg_control = hdr_x.msg_control;
        std_hdr.msg_controllen = hdr_x.msg_controllen;

        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&std_hdr) };
        while !cmsg.is_null() {
            let hdr_val = unsafe { ptr::read_unaligned(cmsg) };
            let cmsg_len = hdr_val.cmsg_len as usize;
            // On macOS recvmsg_x leaves msg_controllen unchanged; zero-filled tail or
            // malformed short cmsg header terminates iteration safely.
            if cmsg_len < mem::size_of::<libc::cmsghdr>() {
                break;
            }
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
            let need_u8 = unsafe { libc::CMSG_LEN(mem::size_of::<u8>() as libc::c_uint) as usize };
            let need_int =
                unsafe { libc::CMSG_LEN(mem::size_of::<libc::c_int>() as libc::c_uint) as usize };
            let need_in_addr =
                unsafe { libc::CMSG_LEN(mem::size_of::<libc::in_addr>() as libc::c_uint) as usize };
            let need_in6_pktinfo = unsafe {
                libc::CMSG_LEN(mem::size_of::<libc::in6_pktinfo>() as libc::c_uint) as usize
            };

            match (hdr_val.cmsg_level, hdr_val.cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_TOS) | (libc::IPPROTO_IP, libc::IP_RECVTOS)
                    if cmsg_len >= need_u8 =>
                {
                    // Darwin IP_RECVTOS delivers a single u8 byte (cmsg_len = 13).
                    ecn_bits = unsafe { ptr::read_unaligned(data_ptr) };
                }
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) if cmsg_len == need_u8 => {
                    ecn_bits = unsafe { ptr::read_unaligned(data_ptr) };
                }
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) if cmsg_len >= need_int => {
                    let v = unsafe { ptr::read_unaligned(data_ptr as *const libc::c_int) };
                    ecn_bits = v as u8;
                }
                (libc::IPPROTO_IP, libc::IP_RECVDSTADDR) if cmsg_len >= need_in_addr => {
                    let in_addr =
                        unsafe { ptr::read_unaligned(data_ptr as *const libc::in_addr) };
                    dst_ip = Some(IpAddr::V4(Ipv4Addr::from(in_addr.s_addr.to_ne_bytes())));
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) if cmsg_len >= need_in6_pktinfo => {
                    let pktinfo =
                        unsafe { ptr::read_unaligned(data_ptr as *const libc::in6_pktinfo) };
                    dst_ip = Some(IpAddr::V6(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr)));
                }
                _ => {}
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&std_hdr, cmsg) };
        }
    }

    let addr = match libc::c_int::from(name.ss_family) {
        libc::AF_INET => {
            // SAFETY: ss_family == AF_INET guarantees a valid sockaddr_in.
            let sin = unsafe { ptr::read_unaligned(name as *const _ as *const libc::sockaddr_in) };
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(sin.sin_port),
            ))
        }
        libc::AF_INET6 => {
            // SAFETY: ss_family == AF_INET6 guarantees a valid sockaddr_in6.
            let sin6 =
                unsafe { ptr::read_unaligned(name as *const _ as *const libc::sockaddr_in6) };
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            ))
        }
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };

    RecvMeta {
        addr,
        len,
        stride: len,
        ecn: EcnCodepoint::from_bits(ecn_bits),
        dst_ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    use std::mem::{align_of, offset_of, size_of};

    /// Verify exact Darwin ARM64 `msghdr_x` C ABI layout against `libc::msghdr`.
    #[cfg(target_os = "macos")]
    #[test]
    fn msghdr_x_abi_layout_matches_darwin_arm64() {
        assert_eq!(size_of::<msghdr_x>(), 56);
        assert_eq!(align_of::<msghdr_x>(), 8);
        assert_eq!(offset_of!(msghdr_x, msg_name), 0);
        assert_eq!(offset_of!(msghdr_x, msg_namelen), 8);
        assert_eq!(offset_of!(msghdr_x, msg_iov), 16);
        assert_eq!(offset_of!(msghdr_x, msg_iovlen), 24);
        assert_eq!(offset_of!(msghdr_x, msg_control), 32);
        assert_eq!(offset_of!(msghdr_x, msg_controllen), 40);
        assert_eq!(offset_of!(msghdr_x, msg_flags), 44);
        assert_eq!(offset_of!(msghdr_x, msg_datalen), 48);

        // First 48 bytes must match libc::msghdr field-for-field.
        assert_eq!(size_of::<libc::msghdr>(), 48);
        assert_eq!(align_of::<libc::msghdr>(), 8);
        assert_eq!(offset_of!(libc::msghdr, msg_name), offset_of!(msghdr_x, msg_name));
        assert_eq!(
            offset_of!(libc::msghdr, msg_namelen),
            offset_of!(msghdr_x, msg_namelen)
        );
        assert_eq!(offset_of!(libc::msghdr, msg_iov), offset_of!(msghdr_x, msg_iov));
        assert_eq!(
            offset_of!(libc::msghdr, msg_iovlen),
            offset_of!(msghdr_x, msg_iovlen)
        );
        assert_eq!(
            offset_of!(libc::msghdr, msg_control),
            offset_of!(msghdr_x, msg_control)
        );
        assert_eq!(
            offset_of!(libc::msghdr, msg_controllen),
            offset_of!(msghdr_x, msg_controllen)
        );
        assert_eq!(
            offset_of!(libc::msghdr, msg_flags),
            offset_of!(msghdr_x, msg_flags)
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn socket_tuning_applies_8mib_buffers_and_dontfrag() {
        let sock = MacOsBatchUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let tuning = sock.tuning();
        assert!(tuning.sndbuf >= 2 * 1024 * 1024, "sndbuf too small: {}", tuning.sndbuf);
        assert!(tuning.rcvbuf >= 2 * 1024 * 1024, "rcvbuf too small: {}", tuning.rcvbuf);
        assert!(tuning.nosigpipe);
        assert!(!sock.may_fragment());
        assert_eq!(sock.max_transmit_segments(), MAX_BATCH_SIZE);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn sendmsg_x_and_recvmsg_x_64_datagram_roundtrip() {
        let sender = MacOsBatchUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let receiver = MacOsBatchUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dst = receiver.local_addr().unwrap();
        let src = sender.local_addr().unwrap();

        let owned: Vec<Vec<u8>> = (0..MAX_BATCH_SIZE)
            .map(|i| {
                let mut pkt = vec![0u8; 1200];
                pkt[0..8].copy_from_slice(&(i as u64).to_le_bytes());
                for (j, b) in pkt[8..].iter_mut().enumerate() {
                    *b = ((i + j) & 0xff) as u8;
                }
                pkt
            })
            .collect();
        let refs: Vec<&[u8]> = owned.iter().map(|v| v.as_slice()).collect();

        let sent = sender.send_datagrams_batch_x(dst, &refs).unwrap();
        assert_eq!(sent, MAX_BATCH_SIZE);

        let send_stats = sender.stats().snapshot();
        assert_eq!(send_stats.sendmsg_x_calls, 1);
        assert_eq!(send_stats.datagrams_sent, MAX_BATCH_SIZE as u64);
        assert_eq!(send_stats.bytes_sent, (MAX_BATCH_SIZE * 1200) as u64);
        assert!((send_stats.datagrams_per_syscall() - 64.0).abs() < 1e-6);

        // Receive all 64 datagrams via recvmsg_x (allow brief loop in case loopback delivers in >1 chunk).
        let mut recv_storage = vec![vec![0u8; 2048]; MAX_BATCH_SIZE];
        let mut received_total = 0usize;
        let mut attempts = 0usize;
        while received_total < MAX_BATCH_SIZE && attempts < 20 {
            attempts += 1;
            let rem = MAX_BATCH_SIZE - received_total;
            let mut slices: Vec<IoSliceMut<'_>> = recv_storage[received_total..]
                .iter_mut()
                .map(|b| IoSliceMut::new(b.as_mut_slice()))
                .collect();
            let mut metas = vec![RecvMeta::default(); rem];
            match receiver.recv_batch_x(&mut slices, &mut metas) {
                Ok(n) => {
                    for (k, m) in metas.iter().enumerate().take(n) {
                        assert_eq!(m.addr, src);
                        assert_eq!(m.len, 1200);
                        let idx = received_total + k;
                        assert_eq!(&recv_storage[idx][..1200], owned[idx].as_slice());
                    }
                    received_total += n;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                Err(e) => panic!("recv_batch_x failed: {e}"),
            }
        }
        assert_eq!(received_total, MAX_BATCH_SIZE);
        let recv_stats = receiver.stats().snapshot();
        assert!(recv_stats.recvmsg_x_calls >= 1);
        assert_eq!(recv_stats.datagrams_received, MAX_BATCH_SIZE as u64);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn quinn_transmit_segments_coalesce_into_single_sendmsg_x() {
        let sender = MacOsBatchUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let receiver = MacOsBatchUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dst = receiver.local_addr().unwrap();

        let payload = vec![0x5a; 10 * 1200];
        let transmit = Transmit {
            destination: dst,
            ecn: Some(EcnCodepoint::Ect0),
            contents: &payload,
            segment_size: Some(1200),
            src_ip: None,
        };

        // Exercise the exact quinn AsyncUdpSocket contract: on initial WouldBlock,
        // wait on UdpPoller::poll_writable (kqueue) and retry try_send.
        let mut poller = sender.clone().create_io_poller();
        loop {
            match sender.try_send(&transmit) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                        .await
                        .unwrap();
                }
                Err(e) => panic!("try_send failed: {e}"),
            }
        }

        let snap = sender.stats().snapshot();
        assert_eq!(snap.sendmsg_x_calls, 1);
        assert_eq!(snap.datagrams_sent, 10);
        assert_eq!(snap.multi_datagram_sends, 1);
        assert_eq!(snap.max_send_batch, 10);
        assert!((snap.datagrams_per_syscall() - 10.0).abs() < 1e-6);

        // Verify receiver receives all 10 datagrams via AsyncUdpSocket::poll_recv.
        let mut bufs = vec![vec![0u8; 2048]; 16];
        let mut total = 0usize;
        while total < 10 {
            let n = std::future::poll_fn(|cx| {
                let mut iovs: Vec<IoSliceMut<'_>> =
                    bufs.iter_mut().map(|b| IoSliceMut::new(b.as_mut_slice())).collect();
                let mut metas = vec![RecvMeta::default(); 16];
                receiver.poll_recv(cx, &mut iovs, &mut metas)
            })
            .await
            .unwrap();
            total += n;
        }
        assert_eq!(total, 10);
    }

    #[tokio::test]
    async fn portable_standard_udp_fallback_roundtrips_and_implements_async_udp_socket() {
        let sender = portable::StandardUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let receiver = portable::StandardUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dst = receiver.bound_addr();
        let src = sender.bound_addr();
        assert!(sender.tuning().sndbuf > 0);
        assert!(sender.tuning().rcvbuf > 0);

        // 1. Direct batch send/recv helper roundtrip (used by bench on non-macOS hosts).
        let owned: Vec<Vec<u8>> = (0..8)
            .map(|i| {
                let mut pkt = vec![0u8; 512];
                pkt[0..8].copy_from_slice(&(i as u64).to_le_bytes());
                pkt
            })
            .collect();
        let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let sent = sender.send_datagrams_batch_x(dst, &refs).unwrap();
        assert_eq!(sent, 8);
        assert_eq!(sender.stats().snapshot().datagrams_sent, 8);

        let mut recv_storage = vec![vec![0u8; 1024]; 8];
        let mut received = 0usize;
        for _ in 0..20 {
            if received == 8 {
                break;
            }
            let rem = 8 - received;
            let mut slices: Vec<IoSliceMut<'_>> = recv_storage[received..]
                .iter_mut()
                .map(|b| IoSliceMut::new(b.as_mut_slice()))
                .collect();
            let mut metas = vec![RecvMeta::default(); rem];
            match receiver.recv_batch_x(&mut slices, &mut metas) {
                Ok(n) => {
                    for (k, m) in metas.iter().enumerate().take(n) {
                        assert_eq!(m.addr, src);
                        assert_eq!(m.len, 512);
                        assert_eq!(&recv_storage[received + k][..512], owned[received + k].as_slice());
                    }
                    received += n;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                Err(e) => panic!("portable recv_batch_x failed: {e}"),
            }
        }
        assert_eq!(received, 8);

        // 2. Single-send helper roundtrip.
        let (single_sent, syscalls) = sender.send_datagrams_single_sendmsg(dst, &refs[..2]).unwrap();
        assert_eq!(single_sent, 2);
        assert_eq!(syscalls, 2);

        // Drain the 2 single-send datagrams before testing AsyncUdpSocket::poll_recv.
        let mut drain_buf = vec![vec![0u8; 1024]; 4];
        let mut drained = 0usize;
        for _ in 0..20 {
            if drained >= 2 {
                break;
            }
            let mut slices: Vec<IoSliceMut<'_>> = drain_buf
                .iter_mut()
                .map(|b| IoSliceMut::new(b.as_mut_slice()))
                .collect();
            let mut metas = vec![RecvMeta::default(); 4];
            match receiver.recv_batch_x(&mut slices, &mut metas) {
                Ok(n) => drained += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                Err(e) => panic!("portable drain failed: {e}"),
            }
        }
        assert_eq!(drained, 2);

        // 3. AsyncUdpSocket try_send + create_io_poller + poll_recv contract.
        sender.stats().reset();
        let payload = vec![0x3c; 1200];
        let transmit = Transmit {
            destination: dst,
            ecn: None,
            contents: &payload,
            segment_size: None,
            src_ip: None,
        };
        let mut poller = sender.clone().create_io_poller();
        loop {
            match sender.try_send(&transmit) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                        .await
                        .unwrap();
                }
                Err(e) => panic!("portable try_send failed: {e}"),
            }
        }
        assert_eq!(sender.stats().snapshot().datagrams_sent, 1);

        let mut bufs = vec![vec![0u8; 2048]; 4];
        let mut got = 0usize;
        while got < 1 {
            let n = std::future::poll_fn(|cx| {
                let mut iovs: Vec<IoSliceMut<'_>> =
                    bufs.iter_mut().map(|b| IoSliceMut::new(b.as_mut_slice())).collect();
                let mut metas = vec![RecvMeta::default(); 4];
                receiver.poll_recv(cx, &mut iovs, &mut metas)
            })
            .await
            .unwrap();
            got += n;
        }
        assert_eq!(got, 1);
        assert_eq!(&bufs[0][..1200], payload.as_slice());
    }
}
