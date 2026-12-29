use crate::logs::LogBuffer;
use crate::tunnel::{StreamHandle, TunnelClient};
use reidns_proto::frame::TargetAddr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

async fn relay_stream(mut local: TcpStream, mut remote: StreamHandle, initial_downstream: &[u8]) {
    if !initial_downstream.is_empty() && local.write_all(initial_downstream).await.is_err() {
        remote.reset();
        return;
    }
    let (mut lr, mut lw) = local.into_split();
    let mut rbuf = vec![0u8; 131072];
    let mut closed_local_read = false;
    let mut closed_remote_read = false;

    while !closed_local_read || !closed_remote_read {
        tokio::select! {
            res = lr.read(&mut rbuf), if !closed_local_read => {
                match res {
                    Ok(0) => {
                        closed_local_read = true;
                        remote.shutdown_write().await;
                    }
                    Ok(n) => {
                        if remote.write_all(&rbuf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        remote.reset();
                        break;
                    }
                }
            }
            maybe = remote.read_chunk(), if !closed_remote_read => {
                match maybe {
                    Some(chunk) => {
                        if lw.write_all(&chunk).await.is_err() {
                            remote.reset();
                            break;
                        }
                    }
                    None => {
                        closed_remote_read = true;
                        let _ = lw.shutdown().await;
                    }
                }
            }
        }
    }
}

async fn handle_socks5(mut sock: TcpStream, tunnel: TunnelClient, logs: Arc<LogBuffer>) {
    let _ = sock.set_nodelay(true);
    let mut hdr = [0u8; 2];
    if sock.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
        return;
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    if sock.read_exact(&mut methods).await.is_err() {
        return;
    }
    if !methods.contains(&0x00) {
        let _ = sock.write_all(&[0x05, 0xFF]).await;
        return;
    }
    if sock.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }

    let mut req = [0u8; 4];
    if sock.read_exact(&mut req).await.is_err() || req[0] != 0x05 {
        return;
    }
    if req[1] != 0x01 {
        // Only CONNECT is supported.
        let _ = sock
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }
    let addr = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            if sock.read_exact(&mut ip).await.is_err() {
                return;
            }
            TargetAddr::Ipv4(Ipv4Addr::from(ip))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            if sock.read_exact(&mut ip).await.is_err() {
                return;
            }
            TargetAddr::Ipv6(Ipv6Addr::from(ip))
        }
        0x03 => {
            let mut len = [0u8; 1];
            if sock.read_exact(&mut len).await.is_err() || len[0] == 0 {
                return;
            }
            let mut dom = vec![0u8; len[0] as usize];
            if sock.read_exact(&mut dom).await.is_err() {
                return;
            }
            let Ok(s) = String::from_utf8(dom) else {
                return;
            };
            TargetAddr::Domain(s)
        }
        _ => {
            let _ = sock
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
    };
    let mut port_buf = [0u8; 2];
    if sock.read_exact(&mut port_buf).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_buf);

    let remote = match tunnel.open_stream(addr, port).await {
        Ok(s) => s,
        Err(e) => {
            logs.debug("socks5", format!("open_stream failed: {e}"));
            let _ = sock
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
    };
    if sock
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .is_err()
    {
        return;
    }
    relay_stream(sock, remote, &[]).await;
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(TargetAddr, u16)> {
    let s = authority.trim();
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (ip_str, after) = rest.split_once(']')?;
        let p = after
            .strip_prefix(':')
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(default_port);
        (ip_str, p)
    } else if let Some((h, p_str)) = s.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        (h, p)
    } else {
        (s, default_port)
    };
    let addr = if let Ok(v4) = host.parse::<Ipv4Addr>() {
        TargetAddr::Ipv4(v4)
    } else if let Ok(v6) = host.parse::<Ipv6Addr>() {
        TargetAddr::Ipv6(v6)
    } else if !host.is_empty() {
        TargetAddr::Domain(host.to_string())
    } else {
        return None;
    };
    Some((addr, port))
}

async fn handle_http_proxy(mut sock: TcpStream, tunnel: TunnelClient, logs: Arc<LogBuffer>) {
    let _ = sock.set_nodelay(true);
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        if buf.len() > 16 * 1024 {
            return;
        }
        let Ok(n) = sock.read(&mut buf_slice(&mut tmp)).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let Ok(header_str) = std::str::from_utf8(&buf[..hdr_end]) else {
        return;
    };
    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        return;
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((addr, port)) = parse_host_port(target, 443) else {
            let _ = sock
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return;
        };
        let mut remote = match tunnel.open_stream(addr, port).await {
            Ok(s) => s,
            Err(e) => {
                logs.debug("http", format!("CONNECT failed: {e}"));
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return;
            }
        };
        if sock
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            remote.reset();
            return;
        }
        let leftover = &buf[hdr_end..];
        if !leftover.is_empty() && remote.write_all(leftover).await.is_err() {
            return;
        }
        relay_stream(sock, remote, &[]).await;
        return;
    }

    // Plain HTTP absolute-URI proxy request: http://host[:port]/path
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"));
    let Some(rest) = rest else {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let Some((addr, port)) = parse_host_port(authority, 80) else {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    };
    let mut remote = match tunnel.open_stream(addr, port).await {
        Ok(s) => s,
        Err(e) => {
            logs.debug("http", format!("open_stream failed: {e}"));
            let _ = sock
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return;
        }
    };

    let mut rebuilt = String::with_capacity(header_str.len());
    rebuilt.push_str(&format!("{method} {path} {version}\r\n"));
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") {
            continue;
        }
        rebuilt.push_str(line);
        rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("\r\n");
    if remote.write_all(rebuilt.as_bytes()).await.is_err() {
        return;
    }
    let leftover = &buf[hdr_end..];
    if !leftover.is_empty() && remote.write_all(leftover).await.is_err() {
        return;
    }
    relay_stream(sock, remote, &[]).await;
}

#[inline]
fn buf_slice(b: &mut [u8]) -> &mut [u8] {
    b
}

pub async fn spawn_socks5_server(
    bind: &str,
    tunnel: TunnelClient,
    logs: Arc<LogBuffer>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind SOCKS5 {bind}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    logs.info("socks5", format!("listening on socks5://{addr}"));
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((sock, _)) => {
                    tokio::spawn(handle_socks5(sock, tunnel.clone(), Arc::clone(&logs)));
                }
                Err(_) => break,
            }
        }
    });
    Ok((addr, task))
}

pub async fn spawn_http_proxy_server(
    bind: &str,
    tunnel: TunnelClient,
    logs: Arc<LogBuffer>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind HTTP proxy {bind}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    logs.info("http", format!("listening on http://{addr}"));
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((sock, _)) => {
                    tokio::spawn(handle_http_proxy(sock, tunnel.clone(), Arc::clone(&logs)));
                }
                Err(_) => break,
            }
        }
    });
    Ok((addr, task))
}
