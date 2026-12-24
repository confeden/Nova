#![deny(improper_ctypes_definitions)]

mod net_win;

use std::panic::catch_unwind;

use serde_json::json;

#[unsafe(no_mangle)]
pub extern "C" fn nova_native_abi_version() -> u32 {
    1
}

/// Returns `1` if any local TCP socket (`127.0.0.1`, `0.0.0.0`, `::1`, `::`) is listening on
/// `port`, `0` otherwise. Returns `2` if the OS query failed and the caller should fall back.
#[unsafe(no_mangle)]
pub extern "C" fn nova_native_tcp_port_listening(port: u16) -> u32 {
    match catch_unwind(|| net_win::is_local_tcp_port_listening(port)) {
        Ok(Some(true)) => 1,
        Ok(Some(false)) => 0,
        _ => 2,
    }
}

/// Measure ICMP RTT in milliseconds to a big-endian IPv4 address (`ip = u32::from_be_bytes(...)`),
/// or `-1` on failure.
#[unsafe(no_mangle)]
pub extern "C" fn nova_native_icmp_rtt(ipv4_be: u32, timeout_ms: u32) -> i32 {
    match catch_unwind(|| net_win::icmp_rtt_ipv4(ipv4_be, timeout_ms)) {
        Ok(Some(ms)) => ms.min(i32::MAX as u32) as i32,
        _ => -1,
    }
}

/// Probe a local SOCKS5 proxy end-to-end (CONNECT literal IPv4 + HTTP status line).
/// Returns elapsed milliseconds (`>= 1`) or `-1` on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nova_native_probe_socks5(
    host_ptr: *const u8,
    host_len: usize,
    port: u16,
    target_ip_be: u32,
    target_port: u16,
    budget_ms: u32,
) -> i32 {
    let res = catch_unwind(|| {
        let host = if host_ptr.is_null() || host_len == 0 {
            "127.0.0.1"
        } else {
            let slice = unsafe { std::slice::from_raw_parts(host_ptr, host_len) };
            std::str::from_utf8(slice).unwrap_or("127.0.0.1")
        };
        let ip = target_ip_be.to_be_bytes();
        net_win::probe_socks5_payload(host, port, ip, target_port, budget_ms)
    });
    match res {
        Ok(Some(ms)) => ms.min(i32::MAX as u32) as i32,
        _ => -1,
    }
}

/// Render a glass plate returning a contiguous buffer `[RGBA8 (w*h*4) | L8 mask (w*h)]`.
/// Caller must free via `nova_native_free(ptr, len)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nova_native_render_glass_plate(
    width: u32,
    height: u32,
    radius: u32,
    has_tint: u8,
    r: u8,
    g: u8,
    b: u8,
    a: u8,
    scale: f32,
    out_len: *mut usize,
) -> *mut u8 {
    if out_len.is_null() {
        return std::ptr::null_mut();
    }
    let res = catch_unwind(|| {
        let tint = if has_tint != 0 { Some([r, g, b, a]) } else { None };
        let (mut rgba, mask) = nova_routing::glass::render_glass_plate(width, height, radius, tint, scale);
        rgba.extend_from_slice(&mask);
        rgba
    });
    let Ok(bytes) = res else {
        unsafe { *out_len = 0 };
        return std::ptr::null_mut();
    };
    let boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let raw = Box::into_raw(boxed) as *mut u8;
    unsafe { *out_len = len };
    raw
}

/// Render an antialiased rounded pill ring returning `RGBA8` (`w*h*4` bytes).
/// Caller must free via `nova_native_free(ptr, len)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nova_native_render_pill_ring(
    width: u32,
    height: u32,
    radius: f32,
    r: u8,
    g: u8,
    b: u8,
    thickness: f32,
    alpha: u8,
    out_len: *mut usize,
) -> *mut u8 {
    if out_len.is_null() {
        return std::ptr::null_mut();
    }
    let res = catch_unwind(|| {
        nova_routing::glass::render_pill_ring(width, height, radius, [r, g, b], thickness, alpha)
    });
    let Ok(bytes) = res else {
        unsafe { *out_len = 0 };
        return std::ptr::null_mut();
    };
    let boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let raw = Box::into_raw(boxed) as *mut u8;
    unsafe { *out_len = len };
    raw
}

/// Execute a `nova-routing` or `probe_hosts` operation and return a UTF-8 JSON buffer allocated
/// for the caller. The caller must release the non-null pointer with `nova_native_free(ptr, len)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nova_native_call(
    op_ptr: *const u8,
    op_len: usize,
    req_ptr: *const u8,
    req_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if out_len.is_null() {
        return std::ptr::null_mut();
    }
    let result = catch_unwind(|| {
        let op = if op_ptr.is_null() || op_len == 0 {
            ""
        } else {
            let slice = unsafe { std::slice::from_raw_parts(op_ptr, op_len) };
            std::str::from_utf8(slice).map_err(|_| "invalid utf-8 op".to_owned())?
        };
        let req = if req_ptr.is_null() || req_len == 0 {
            "{}"
        } else {
            let slice = unsafe { std::slice::from_raw_parts(req_ptr, req_len) };
            std::str::from_utf8(slice).map_err(|_| "invalid utf-8 request".to_owned())?
        };
        if op == "probe_hosts" {
            net_win::probe_hosts_batch(req)
        } else {
            nova_routing::dispatch(op, req)
        }
    });

    let payload = match result {
        Ok(Ok(data_json)) => format!("{{\"ok\":true,\"data\":{data_json}}}"),
        Ok(Err(err)) => json!({"ok": false, "error": err}).to_string(),
        Err(_) => json!({"ok": false, "error": "panic inside nova_native_call"}).to_string(),
    };

    let bytes = payload.into_bytes().into_boxed_slice();
    let len = bytes.len();
    let raw = Box::into_raw(bytes) as *mut u8;
    unsafe { *out_len = len };
    raw
}

/// Free a buffer previously returned by `nova_native_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nova_native_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    unsafe {
        let slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
        let _ = Box::from_raw(slice);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn abi_roundtrip_and_error_handling() {
        assert_eq!(nova_native_abi_version(), 1);
        let op = b"selector_spec";
        let req = b"{}";
        let mut out_len = 0usize;
        let ptr = unsafe {
            nova_native_call(op.as_ptr(), op.len(), req.as_ptr(), req.len(), &mut out_len)
        };
        assert!(!ptr.is_null());
        let resp: serde_json::Value = unsafe {
            let slice = std::slice::from_raw_parts(ptr, out_len);
            serde_json::from_slice(slice).unwrap()
        };
        unsafe { nova_native_free(ptr, out_len) };
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["data"]["primary_chips"][1]["key"], "proton");
        assert_eq!(resp["data"]["primary_chips"][2]["key"], "nova");

        let bad_op = b"no_such_op";
        let mut err_len = 0usize;
        let err_ptr = unsafe {
            nova_native_call(bad_op.as_ptr(), bad_op.len(), req.as_ptr(), req.len(), &mut err_len)
        };
        let err_resp: serde_json::Value = unsafe {
            let slice = std::slice::from_raw_parts(err_ptr, err_len);
            serde_json::from_slice(slice).unwrap()
        };
        unsafe { nova_native_free(err_ptr, err_len) };
        assert_eq!(err_resp["ok"], false);
    }

    #[test]
    fn tcp_port_listening_and_socks5_probe_work() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(nova_native_tcp_port_listening(port), 1);

        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        assert_eq!(nova_native_tcp_port_listening(closed_port), 0);

        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut g = [0u8; 3];
            sock.read_exact(&mut g).unwrap();
            assert_eq!(g, [5, 1, 0]);
            sock.write_all(&[5, 0]).unwrap();
            let mut req = [0u8; 10];
            sock.read_exact(&mut req).unwrap();
            assert_eq!(req[0..4], [5, 1, 0, 1]);
            sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).unwrap();
            let mut http_buf = [0u8; 128];
            let _ = sock.read(&mut http_buf).unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
        });

        let host = b"127.0.0.1";
        let ms = unsafe {
            nova_native_probe_socks5(
                host.as_ptr(),
                host.len(),
                port,
                u32::from_be_bytes([1, 1, 1, 1]),
                80,
                2000,
            )
        };
        assert!(ms >= 1);
        handle.join().unwrap();
    }

    #[test]
    fn glass_and_pill_ring_c_abi_buffers_match_expected_sizes() {
        let mut len = 0usize;
        let ptr = unsafe {
            nova_native_render_glass_plate(80, 28, 14, 0, 0, 0, 0, 0, 1.0, &mut len)
        };
        assert!(!ptr.is_null());
        assert_eq!(len, 80 * 28 * 5);
        unsafe { nova_native_free(ptr, len) };

        let mut rlen = 0usize;
        let rptr = unsafe {
            nova_native_render_pill_ring(90, 28, 14.0, 230, 216, 90, 1.5, 220, &mut rlen)
        };
        assert!(!rptr.is_null());
        assert_eq!(rlen, 90 * 28 * 4);
        unsafe { nova_native_free(rptr, rlen) };
    }
}
