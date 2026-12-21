use anyhow::{Context, Result, anyhow};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};

const MAX_NATIVE_MSG_BYTES: usize = 8 * 1024 * 1024;

/// Reads a single Chrome Native Messaging frame: 4-byte LE u32 length + UTF-8 JSON bytes.
pub async fn read_native_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<String>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(Some(String::new()));
    }
    if len > MAX_NATIVE_MSG_BYTES {
        return Err(anyhow!("Native messaging frame too large: {} bytes", len));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let text = String::from_utf8(buf).context("Native messaging payload is not valid UTF-8")?;
    Ok(Some(text))
}

/// Writes a single Chrome Native Messaging frame: 4-byte LE u32 length + UTF-8 JSON bytes.
pub async fn write_native_message<W: AsyncWrite + Unpin>(writer: &mut W, json_str: &str) -> Result<()> {
    let bytes = json_str.as_bytes();
    let len = u32::try_from(bytes.len())
        .map_err(|_| anyhow!("Native messaging reply exceeds u32 length"))?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Runs Chrome Native Messaging host mode (`uab-daemon --native-host --port 4890`).
/// Bridges 4-byte length-prefixed JSON on stdin/stdout to `ws://127.0.0.1:{port}/ws/extension?transport=native`.
/// M2: Authenticates via `Authorization: Bearer` upgrade header (ZERO tokens in the URL).
pub async fn run_native_host(host: &str, port: u16, admin_token: &str) -> Result<()> {
    let display_url = format!("ws://{}:{}/ws/extension?transport=native", host, port);
    let bearer_header = if admin_token.trim().is_empty() {
        None
    } else {
        Some(format!("Bearer {}", admin_token.trim()))
    };
    let (to_stdout_tx, mut to_stdout_rx) = mpsc::unbounded_channel::<String>();
    let (from_stdin_tx, mut from_stdin_rx) = mpsc::unbounded_channel::<String>();

    // Task 1: serialize stdout writes cleanly with 4-byte LE framing
    let stdout_task = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(frame) = to_stdout_rx.recv().await {
            if write_native_message(&mut stdout, &frame).await.is_err() {
                break;
            }
        }
    });

    // Task 2: read framed Chrome messages from stdin
    let stdin_task = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        while let Ok(Some(msg)) = read_native_message(&mut stdin).await {
            if msg.is_empty() {
                continue;
            }
            if from_stdin_tx.send(msg).is_err() {
                break;
            }
        }
    });

    // Task 3: maintain WebSocket connection to local bridge-core daemon with header auth (M2)
    loop {
        let mut req = display_url.as_str().into_client_request()?;
        if let Some(ref auth_val) = bearer_header {
            if let Ok(hv) = HeaderValue::from_str(auth_val) {
                req.headers_mut().insert("Authorization", hv);
            }
        }
        match tokio::time::timeout(Duration::from_secs(2), connect_async(req)).await {
            Ok(Ok((ws_stream, _))) => {
                let _ = to_stdout_tx.send(
                    json!({ "type": "daemon_connected", "url": display_url }).to_string(),
                );
                let (mut ws_sink, mut ws_source) = ws_stream.split();
                let mut stdin_closed = false;

                loop {
                    tokio::select! {
                        maybe_in = from_stdin_rx.recv() => {
                            match maybe_in {
                                Some(msg) => {
                                    if ws_sink.send(Message::Text(msg.into())).await.is_err() {
                                        break;
                                    }
                                }
                                None => {
                                    stdin_closed = true;
                                    break;
                                }
                            }
                        }
                        maybe_ws = ws_source.next() => {
                            match maybe_ws {
                                Some(Ok(Message::Text(txt))) => {
                                    if to_stdout_tx.send(txt.to_string()).is_err() {
                                        stdin_closed = true;
                                        break;
                                    }
                                }
                                Some(Ok(Message::Close(_))) | None => break,
                                Some(Err(_)) => break,
                                _ => {}
                            }
                        }
                    }
                }

                if stdin_closed {
                    break;
                }
                let _ = to_stdout_tx.send(
                    json!({ "type": "daemon_disconnected", "url": display_url }).to_string(),
                );
            }
            _ => {
                // Daemon offline: wait briefly for either a stdin ping/message or retry tick
                tokio::select! {
                    maybe_in = from_stdin_rx.recv() => {
                        match maybe_in {
                            Some(raw) => {
                                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                                    if val.get("type").and_then(|v| v.as_str()) == Some("ping") {
                                        let _ = to_stdout_tx.send(json!({
                                            "type": "pong",
                                            "daemonConnected": false,
                                            "daemonUrl": display_url,
                                        }).to_string());
                                    } else {
                                        let _ = to_stdout_tx.send(json!({
                                            "type": "error",
                                            "error": format!("bridge-daemon offline at {}", display_url),
                                        }).to_string());
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
                }
            }
        }
    }

    stdin_task.abort();
    drop(to_stdout_tx);
    let _ = stdout_task.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trips_chrome_native_messaging_length_prefix() {
        let mut buf: Vec<u8> = Vec::new();
        let payload = r#"{"type":"ping","hello":"uab"}"#;
        write_native_message(&mut buf, payload).await.unwrap();

        assert_eq!(&buf[..4], &(payload.len() as u32).to_le_bytes());
        let mut cursor = std::io::Cursor::new(buf);
        let decoded = read_native_message(&mut cursor).await.unwrap().unwrap();
        assert_eq!(decoded, payload);
        assert!(read_native_message(&mut cursor).await.unwrap().is_none());
    }
}
