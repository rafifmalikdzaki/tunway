use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::client::IpcClient;

/// Connects to `host:port` through the specified profile's `socks5h://` endpoint
/// (or resolves the profile via `explain_route` when `profile` is `None`), then relays
/// `stdin`/`stdout` bidirectionally for use as an SSH `ProxyCommand`.
pub async fn run_nc(
    client: &IpcClient,
    profile: Option<&str>,
    host: &str,
    port: u16,
) -> Result<()> {
    let target_profile = match profile {
        Some(id) => id.to_string(),
        None => {
            let explained = client.explain_route(host).await?;
            explained.target_profile
        }
    };

    let mut stream = if target_profile == "direct" {
        TcpStream::connect((host, port))
            .await
            .with_context(|| format!("could not connect directly to '{host}:{port}'"))?
    } else {
        let snapshot = client.connect_profile(&target_profile).await?;
        let endpoint = snapshot.endpoint.ok_or_else(|| {
            anyhow::anyhow!(
                "Profile '{target_profile}' connected without a local SOCKS5h endpoint."
            )
        })?;
        socks5h_connect(endpoint.bind_addr, host, port).await?
    };

    let (mut remote_rx, mut remote_tx) = stream.split();
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    let to_remote = async {
        let _ = tokio::io::copy(&mut stdin, &mut remote_tx).await;
        let _ = remote_tx.shutdown().await;
    };
    let from_remote = async {
        let _ = tokio::io::copy(&mut remote_rx, &mut stdout).await;
        let _ = stdout.flush().await;
    };

    tokio::join!(to_remote, from_remote);
    Ok(())
}

/// Performs an RFC 1928 SOCKS5 CONNECT handshake against `proxy_addr`.
/// Hostnames are ALWAYS sent with `ATYP = 0x03` (DOMAINNAME) so DNS resolves remotely
/// through the VPN tunnel (`socks5h://`), never on the host.
pub async fn socks5h_connect(proxy_addr: SocketAddr, host: &str, port: u16) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy_addr).await.with_context(|| {
        format!(
            "could not connect to local SOCKS5h proxy at '{proxy_addr}'.\nFix: verify the tunnel is healthy with `tunway status`"
        )
    })?;

    // Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No Auth).
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting_reply = [0u8; 2];
    stream
        .read_exact(&mut greeting_reply)
        .await
        .context("SOCKS5 proxy closed connection during greeting")?;
    if greeting_reply[0] != 0x05 || greeting_reply[1] != 0x00 {
        bail!(
            "SOCKS5 proxy at '{proxy_addr}' rejected no-auth handshake (reply: {:02x} {:02x}).",
            greeting_reply[0],
            greeting_reply[1]
        );
    }

    // CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT.
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            bail!("invalid target hostname '{host}' (must be 1..=255 bytes)");
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    stream.flush().await?;

    // Read CONNECT reply header: VER, REP, RSV, ATYP.
    let mut reply_head = [0u8; 4];
    stream
        .read_exact(&mut reply_head)
        .await
        .context("SOCKS5 proxy closed connection before CONNECT reply")?;
    if reply_head[0] != 0x05 {
        bail!("invalid SOCKS5 version {} in reply", reply_head[0]);
    }
    if reply_head[1] != 0x00 {
        bail!(
            "SOCKS5 CONNECT to '{host}:{port}' failed: {}",
            socks5_reply_reason(reply_head[1])
        );
    }

    // Drain BND.ADDR + BND.PORT according to ATYP.
    match reply_head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        atyp => bail!("unsupported SOCKS5 reply address type 0x{atyp:02x}"),
    }

    Ok(stream)
}

fn socks5_reply_reason(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn socks5h_connect_sends_domain_atyp_for_remote_dns_and_relays_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut head = [0u8; 4];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 0x05);
            assert_eq!(head[1], 0x01);
            // Must be ATYP=0x03 (DOMAINNAME) so DNS resolves remotely.
            assert_eq!(head[3], 0x03);

            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await.unwrap();
            let mut domain = vec![0u8; usize::from(len[0])];
            sock.read_exact(&mut domain).await.unwrap();
            let mut port_bytes = [0u8; 2];
            sock.read_exact(&mut port_bytes).await.unwrap();

            assert_eq!(String::from_utf8(domain).unwrap(), "git.corp.internal");
            assert_eq!(u16::from_be_bytes(port_bytes), 22);

            // Success reply with 127.0.0.1:0.
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            // Echo one payload line back.
            let mut payload = [0u8; 5];
            sock.read_exact(&mut payload).await.unwrap();
            sock.write_all(&payload).await.unwrap();
        });

        let mut tunnel = socks5h_connect(proxy_addr, "git.corp.internal", 22)
            .await
            .unwrap();
        tunnel.write_all(b"hello").await.unwrap();
        let mut echoed = [0u8; 5];
        tunnel.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello");

        server.await.unwrap();
    }
}
