use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const DEFAULT_HTTP_TRACE_REQ: &[u8] = b"GET /cdn-cgi/trace HTTP/1.1\r\n\
Host: one.one.one.one\r\n\
User-Agent: Nova/probe\r\n\
Accept: */*\r\n\
Connection: close\r\n\r\n";

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const MIB_TCP_STATE_LISTEN: u32 = 2;
    const IP_SUCCESS: u32 = 0;
    const INVALID_HANDLE: usize = usize::MAX;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcpRow {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcp6Row {
        state: u32,
        local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
    }

    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut c_void,
        options: IpOptionInformation,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetTcpTable(tcp_table: *mut u8, size_pointer: *mut u32, order: i32) -> u32;
        fn GetTcp6Table(tcp_table: *mut u8, size_pointer: *mut u32, order: i32) -> u32;
        fn IcmpCreateFile() -> *mut c_void;
        fn IcmpSendEcho(
            icmp_handle: *mut c_void,
            destination_address: u32,
            request_data: *const u8,
            request_size: u16,
            request_options: *const IpOptionInformation,
            reply_buffer: *mut u8,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    struct SharedIcmpHandle(usize);

    static ICMP_HANDLE: OnceLock<Option<SharedIcmpHandle>> = OnceLock::new();

    fn icmp_handle() -> Option<*mut c_void> {
        let holder = ICMP_HANDLE.get_or_init(|| {
            let h = unsafe { IcmpCreateFile() } as usize;
            if h == 0 || h == INVALID_HANDLE || h == u32::MAX as usize {
                None
            } else {
                Some(SharedIcmpHandle(h))
            }
        });
        holder.as_ref().map(|h| h.0 as *mut c_void)
    }

    #[inline]
    fn decode_port(dw_port: u32) -> u16 {
        u16::from_be((dw_port & 0xffff) as u16)
    }

    fn tcp4_listening_on(port: u16) -> Option<bool> {
        let mut size: u32 = 4096;
        let mut buf = Vec::<u8>::new();
        for _ in 0..4 {
            buf.resize(size as usize, 0);
            let rc = unsafe { GetTcpTable(buf.as_mut_ptr(), &mut size, 0) };
            if rc == NO_ERROR {
                if buf.len() < 4 {
                    return Some(false);
                }
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibTcpRow>();
                let max_rows = (buf.len() - 4) / row_size;
                let n = count.min(max_rows);
                let loopback = u32::from_ne_bytes([127, 0, 0, 1]);
                let rows_ptr = unsafe { buf.as_ptr().add(4) as *const MibTcpRow };
                for i in 0..n {
                    let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(i)) };
                    if row.dw_state == MIB_TCP_STATE_LISTEN
                        && decode_port(row.dw_local_port) == port
                        && (row.dw_local_addr == 0 || row.dw_local_addr == loopback)
                    {
                        return Some(true);
                    }
                }
                return Some(false);
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            size = size.saturating_add(size / 4).max(4096);
        }
        None
    }

    fn tcp6_listening_on(port: u16) -> Option<bool> {
        let mut size: u32 = 4096;
        let mut buf = Vec::<u8>::new();
        for _ in 0..4 {
            buf.resize(size as usize, 0);
            let rc = unsafe { GetTcp6Table(buf.as_mut_ptr(), &mut size, 0) };
            if rc == NO_ERROR {
                if buf.len() < 4 {
                    return Some(false);
                }
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibTcp6Row>();
                let max_rows = (buf.len() - 4) / row_size;
                let n = count.min(max_rows);
                let any6 = [0u8; 16];
                let mut loopback6 = [0u8; 16];
                loopback6[15] = 1;
                let rows_ptr = unsafe { buf.as_ptr().add(4) as *const MibTcp6Row };
                for i in 0..n {
                    let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(i)) };
                    if row.state == MIB_TCP_STATE_LISTEN
                        && decode_port(row.dw_local_port) == port
                        && (row.local_addr == any6 || row.local_addr == loopback6)
                    {
                        return Some(true);
                    }
                }
                return Some(false);
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            size = size.saturating_add(size / 4).max(4096);
        }
        None
    }

    pub fn is_local_tcp_port_listening(port: u16) -> Option<bool> {
        if port == 0 {
            return Some(false);
        }
        let v4 = tcp4_listening_on(port)?;
        if v4 {
            return Some(true);
        }
        match tcp6_listening_on(port) {
            Some(v6) => Some(v6),
            None => Some(false),
        }
    }

    pub fn icmp_rtt_ipv4(ipv4_be: u32, timeout_ms: u32) -> Option<u32> {
        let handle = icmp_handle()?;
        let payload = b"nova";
        let reply_size = std::mem::size_of::<IcmpEchoReply>() + payload.len() + 16;
        let mut buf = vec![0u8; reply_size];
        let dest_addr = ipv4_be.to_be();
        let answered = unsafe {
            IcmpSendEcho(
                handle,
                dest_addr,
                payload.as_ptr(),
                payload.len() as u16,
                std::ptr::null(),
                buf.as_mut_ptr(),
                reply_size as u32,
                timeout_ms.max(1),
            )
        };
        if answered == 0 {
            return None;
        }
        let reply = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const IcmpEchoReply) };
        if reply.status != IP_SUCCESS {
            return None;
        }
        Some(reply.round_trip_time.max(1))
    }
}

#[cfg(not(windows))]
mod win {
    pub fn is_local_tcp_port_listening(_port: u16) -> Option<bool> {
        None
    }

    pub fn icmp_rtt_ipv4(_ipv4_be: u32, _timeout_ms: u32) -> Option<u32> {
        None
    }
}

pub use win::{icmp_rtt_ipv4, is_local_tcp_port_listening};

fn step_timeout(deadline: Instant, cap_ms: Option<u64>) -> Option<Duration> {
    let rem = deadline.checked_duration_since(Instant::now())?;
    if rem.is_zero() {
        return None;
    }
    let mut ms = rem.as_millis() as u64;
    if let Some(cap) = cap_ms {
        ms = ms.min(cap);
    }
    Some(Duration::from_millis(ms.max(50)))
}

fn read_exact_deadline(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> bool {
    let mut off = 0;
    while off < buf.len() {
        let Some(tmo) = step_timeout(deadline, None) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(tmo));
        match stream.read(&mut buf[off..]) {
            Ok(0) => return false,
            Ok(n) => off += n,
            Err(_) => return false,
        }
    }
    true
}

fn skip_bound_addr(stream: &mut TcpStream, atyp: u8, deadline: Instant) -> bool {
    match atyp {
        0x01 => {
            let mut tail = [0u8; 6];
            read_exact_deadline(stream, &mut tail, deadline)
        }
        0x04 => {
            let mut tail = [0u8; 18];
            read_exact_deadline(stream, &mut tail, deadline)
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            if !read_exact_deadline(stream, &mut len_buf, deadline) {
                return false;
            }
            let mut tail = vec![0u8; usize::from(len_buf[0]) + 2];
            read_exact_deadline(stream, &mut tail, deadline)
        }
        _ => false,
    }
}

pub fn probe_socks5_payload(
    host: &str,
    port: u16,
    target_ip: [u8; 4],
    target_port: u16,
    budget_ms: u32,
) -> Option<u32> {
    if port == 0 || host.trim().is_empty() {
        return None;
    }
    let started = Instant::now();
    let deadline = started + Duration::from_millis(u64::from(budget_ms.max(300)));
    let addr: SocketAddr = if let Ok(ip) = host.trim().parse() {
        SocketAddr::new(ip, port)
    } else {
        (host.trim(), port)
            .to_socket_addrs()
            .ok()?
            .find(|a| a.is_ipv4())?
    };

    let conn_tmo = step_timeout(deadline, Some(1500))?;
    let mut stream = TcpStream::connect_timeout(&addr, conn_tmo).ok()?;
    let _ = stream.set_nodelay(true);

    let write_tmo = step_timeout(deadline, None)?;
    let _ = stream.set_write_timeout(Some(write_tmo));
    stream.write_all(&[0x05, 0x01, 0x00]).ok()?;

    let mut greeting = [0u8; 2];
    if !read_exact_deadline(&mut stream, &mut greeting, deadline) || greeting != [0x05, 0x00] {
        return None;
    }

    let tport = target_port.to_be_bytes();
    let req = [
        0x05,
        0x01,
        0x00,
        0x01,
        target_ip[0],
        target_ip[1],
        target_ip[2],
        target_ip[3],
        tport[0],
        tport[1],
    ];
    let write_tmo = step_timeout(deadline, None)?;
    let _ = stream.set_write_timeout(Some(write_tmo));
    stream.write_all(&req).ok()?;

    let mut head = [0u8; 4];
    if !read_exact_deadline(&mut stream, &mut head, deadline) || head[0] != 0x05 || head[1] != 0x00 {
        return None;
    }
    if !skip_bound_addr(&mut stream, head[3], deadline) {
        return None;
    }

    let write_tmo = step_timeout(deadline, None)?;
    let _ = stream.set_write_timeout(Some(write_tmo));
    stream.write_all(DEFAULT_HTTP_TRACE_REQ).ok()?;

    let mut seen = [0u8; 7];
    if !read_exact_deadline(&mut stream, &mut seen, deadline) {
        return None;
    }
    if &seen == b"HTTP/1." {
        Some((started.elapsed().as_millis() as u32).max(1))
    } else {
        None
    }
}

fn resolve_v4(host: &str) -> Option<Ipv4Addr> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    (trimmed, 80u16)
        .to_socket_addrs()
        .ok()?
        .find_map(|addr| match addr {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        })
}

fn tcp_rtt(host: &str, port: u16, timeout_ms: u32) -> Option<u32> {
    let trimmed = host.trim();
    if trimmed.is_empty() || port == 0 {
        return None;
    }
    let timeout = Duration::from_millis(u64::from(timeout_ms.max(50)));
    let started = Instant::now();
    let addr: SocketAddr = if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        SocketAddr::V4(SocketAddrV4::new(ip, port))
    } else {
        (trimmed, port).to_socket_addrs().ok()?.next()?
    };
    TcpStream::connect_timeout(&addr, timeout).ok()?;
    Some((started.elapsed().as_millis() as u32).max(1))
}

fn probe_single_host(host: &str, ports: &[u16], timeout_ms: u32) -> (Option<u32>, &'static str) {
    if let Some(ipv4) = resolve_v4(host) {
        if let Some(ms) = icmp_rtt_ipv4(u32::from(ipv4), timeout_ms) {
            return (Some(ms), "icmp");
        }
    }
    for &port in ports {
        if port > 0 {
            if let Some(ms) = tcp_rtt(host, port, timeout_ms) {
                return (Some(ms), "tcp");
            }
        }
    }
    (None, "")
}

struct HostTargetSpec {
    host: String,
    ports: Vec<u16>,
}

struct ProbeHostsReq {
    targets: HashMap<String, HostTargetSpec>,
    timeout_ms: u32,
    max_workers: usize,
    pace_ms: u64,
}

fn parse_probe_hosts_req(req_json: &str) -> Result<ProbeHostsReq, String> {
    let val: Value = if req_json.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(req_json).map_err(|e| e.to_string())?
    };
    let mut targets = HashMap::new();
    if let Some(obj) = val.get("targets").and_then(Value::as_object) {
        for (key, spec_val) in obj {
            let host = spec_val
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let ports = spec_val
                .get("ports")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| p.as_u64().and_then(|n| u16::try_from(n).ok()))
                        .collect()
                })
                .unwrap_or_default();
            targets.insert(key.clone(), HostTargetSpec { host, ports });
        }
    }
    let timeout_ms = val
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .map(|v| v as u32)
        .unwrap_or(1200);
    let max_workers = val
        .get("max_workers")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(8);
    let pace_ms = val.get("pace_ms").and_then(Value::as_u64).unwrap_or(0);
    Ok(ProbeHostsReq {
        targets,
        timeout_ms,
        max_workers,
        pace_ms,
    })
}

pub fn probe_hosts_batch(req_json: &str) -> Result<String, String> {
    let parsed = parse_probe_hosts_req(req_json)?;
    let mut seen_hosts = HashSet::new();
    let mut unique_work: Vec<(String, Vec<u16>)> = Vec::new();
    for spec in parsed.targets.values() {
        let host = spec.host.trim().to_owned();
        if host.is_empty() || !seen_hosts.insert(host.clone()) {
            continue;
        }
        let ports = if spec.ports.is_empty() {
            vec![443, 80]
        } else {
            spec.ports.clone()
        };
        unique_work.push((host, ports));
    }

    let workers = parsed.max_workers.clamp(1, 32).min(unique_work.len().max(1));
    let work_q = Arc::new(Mutex::new(unique_work));
    let pace_gate = Arc::new(Mutex::new(()));
    let results = Arc::new(Mutex::new(HashMap::<String, (Option<u32>, &'static str)>::new()));
    let timeout_ms = parsed.timeout_ms.max(50);
    let pace = Duration::from_millis(parsed.pace_ms);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let work_q = Arc::clone(&work_q);
            let pace_gate = Arc::clone(&pace_gate);
            let results = Arc::clone(&results);
            scope.spawn(move || {
                loop {
                    let next = {
                        let mut q = work_q.lock().unwrap_or_else(|e| e.into_inner());
                        q.pop()
                    };
                    let Some((host, ports)) = next else {
                        break;
                    };
                    if !pace.is_zero() {
                        let _g = pace_gate.lock().unwrap_or_else(|e| e.into_inner());
                        std::thread::sleep(pace);
                    }
                    let res = probe_single_host(&host, &ports, timeout_ms);
                    results
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(host, res);
                }
            });
        }
    });

    let map = results.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = serde_json::Map::new();
    for (key, spec) in &parsed.targets {
        let host = spec.host.trim();
        let (ms, method) = map.get(host).copied().unwrap_or((None, ""));
        out.insert(key.clone(), json!({"ms": ms, "method": method}));
    }
    serde_json::to_string(&Value::Object(out)).map_err(|e| e.to_string())
}
