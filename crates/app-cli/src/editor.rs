use anyhow::{Context, Result, bail};
use core_proxy::{ApprovalAction, PendingApprovalInfo};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub struct Editor(BufReader<TcpStream>);

impl Editor {
    pub async fn connect(port: u16) -> Result<Self> {
        let keys =
            std::env::var("AGENTGUARD_EDITOR_KEYS").context("launch from the VS Code extension")?;
        if keys.len() != 128 || !keys.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid editor handshake");
        }
        let (client, server) = keys.split_at(64);
        timeout(Duration::from_secs(5), async {
            let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
            stream.write_all(client.as_bytes()).await?;
            let mut reply = [0u8; 64];
            stream.read_exact(&mut reply).await?;
            if server.as_bytes() != reply {
                bail!("editor handshake failed");
            }
            Ok(Self(BufReader::new(stream)))
        })
        .await?
    }

    /// Send metadata only. Never send a URL query string, request body or credentials.
    pub async fn decide(&mut self, info: &PendingApprovalInfo) -> Result<ApprovalAction> {
        let mut request = serde_json::to_vec(&serde_json::json!({
            "id": info.id,
            "host": info.host,
            "method": info.method,
            "hits": info.secret_hits,
        }))?;
        request.push(b'\n');
        self.0.get_mut().write_all(&request).await?;
        let mut reply = String::new();
        (&mut self.0).take(256).read_line(&mut reply).await?;
        if !reply.ends_with('\n') {
            bail!("editor disconnected");
        }
        Ok(if reply.trim_end() == format!("{} allow", info.id) {
            ApprovalAction::AllowOnce
        } else {
            ApprovalAction::BlockAndMock403
        })
    }
}
