use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use snow::{HandshakeState, TransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_VERSION: u16 = 1;
pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const MAX_RAW_FRAME: usize = 65_535;
const MAX_PLAINTEXT_CHUNK: usize = 60_000;
const MAX_MESSAGE: usize = 16 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub struct ClientHello {
    pub version: u16,
    pub device_name: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ServerHello {
    Ready { server_name: String },
    PairingRequired { server_name: String, code: String },
    Unauthorized { message: String },
    Error { message: String },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PairDecision {
    pub accepted: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PairResult {
    Paired,
    Rejected { message: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyRequest {
    pub method: String,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub body_b64: String,
}

impl ProxyRequest {
    pub fn new(
        method: String,
        path_and_query: String,
        headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Self {
        Self {
            method,
            path_and_query,
            headers,
            body_b64: BASE64.encode(body),
        }
    }

    pub fn body(&self) -> Result<Vec<u8>> {
        BASE64
            .decode(&self.body_b64)
            .context("invalid request body")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_b64: String,
}

impl ProxyResponse {
    pub fn new(status: u16, headers: Vec<(String, String)>, body: &[u8]) -> Self {
        Self {
            status,
            headers,
            body_b64: BASE64.encode(body),
        }
    }

    pub fn error(status: u16, message: impl AsRef<str>) -> Self {
        Self::new(
            status,
            vec![("content-type".into(), "text/plain; charset=utf-8".into())],
            message.as_ref().as_bytes(),
        )
    }

    pub fn body(&self) -> Result<Vec<u8>> {
        BASE64
            .decode(&self.body_b64)
            .context("invalid response body")
    }
}

pub async fn send_raw<S>(stream: &mut S, payload: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    if payload.len() > MAX_RAW_FRAME {
        bail!("frame exceeds {MAX_RAW_FRAME} bytes");
    }
    stream.write_u32(payload.len() as u32).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn recv_raw<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let len = stream.read_u32().await? as usize;
    if len > MAX_RAW_FRAME {
        bail!("incoming frame exceeds {MAX_RAW_FRAME} bytes");
    }
    let mut payload = vec![0; len];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

pub async fn initiator_handshake<S>(
    stream: &mut S,
    private_key: &[u8],
) -> Result<(TransportState, Vec<u8>, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut handshake = noise_builder(private_key)?.build_initiator()?;
    let mut buffer = vec![0_u8; MAX_RAW_FRAME];

    let len = handshake.write_message(&[], &mut buffer)?;
    send_raw(stream, &buffer[..len]).await?;

    let frame = recv_raw(stream).await?;
    handshake.read_message(&frame, &mut buffer)?;

    let len = handshake.write_message(&[], &mut buffer)?;
    send_raw(stream, &buffer[..len]).await?;

    finish_handshake(handshake)
}

pub async fn responder_handshake<S>(
    stream: &mut S,
    private_key: &[u8],
) -> Result<(TransportState, Vec<u8>, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut handshake = noise_builder(private_key)?.build_responder()?;
    let mut buffer = vec![0_u8; MAX_RAW_FRAME];

    let frame = recv_raw(stream).await?;
    handshake.read_message(&frame, &mut buffer)?;

    let len = handshake.write_message(&[], &mut buffer)?;
    send_raw(stream, &buffer[..len]).await?;

    let frame = recv_raw(stream).await?;
    handshake.read_message(&frame, &mut buffer)?;

    finish_handshake(handshake)
}

fn noise_builder(private_key: &[u8]) -> Result<snow::Builder<'_>> {
    let params = NOISE_PATTERN.parse().context("invalid Noise pattern")?;
    Ok(snow::Builder::new(params).local_private_key(private_key))
}

fn finish_handshake(handshake: HandshakeState) -> Result<(TransportState, Vec<u8>, Vec<u8>)> {
    let remote_static = handshake
        .get_remote_static()
        .context("Noise handshake did not provide a remote static key")?
        .to_vec();
    let handshake_hash = handshake.get_handshake_hash().to_vec();
    Ok((
        handshake.into_transport_mode()?,
        remote_static,
        handshake_hash,
    ))
}

pub async fn send_secure<S, T>(
    stream: &mut S,
    transport: &mut TransportState,
    value: &T,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value)?;
    if payload.len() > MAX_MESSAGE {
        bail!("message exceeds {} MiB", MAX_MESSAGE / 1024 / 1024);
    }
    let chunk_payload = MAX_PLAINTEXT_CHUNK - 8;
    let total = payload.len().div_ceil(chunk_payload).max(1);
    let mut encrypted = vec![0_u8; MAX_RAW_FRAME];

    for index in 0..total {
        let start = index * chunk_payload;
        let end = (start + chunk_payload).min(payload.len());
        let mut plain = Vec::with_capacity(8 + end.saturating_sub(start));
        plain.extend_from_slice(&(index as u32).to_be_bytes());
        plain.extend_from_slice(&(total as u32).to_be_bytes());
        plain.extend_from_slice(&payload[start..end]);
        let len = transport.write_message(&plain, &mut encrypted)?;
        send_raw(stream, &encrypted[..len]).await?;
    }
    Ok(())
}

pub async fn recv_secure<S, T>(stream: &mut S, transport: &mut TransportState) -> Result<T>
where
    S: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut assembled = Vec::new();
    let mut expected_total: Option<usize> = None;
    let mut next_index = 0_usize;
    let mut plain = vec![0_u8; MAX_RAW_FRAME];

    loop {
        let frame = recv_raw(stream).await?;
        let len = transport.read_message(&frame, &mut plain)?;
        if len < 8 {
            bail!("invalid encrypted chunk header");
        }
        let index = u32::from_be_bytes(plain[0..4].try_into().unwrap()) as usize;
        let total = u32::from_be_bytes(plain[4..8].try_into().unwrap()) as usize;
        if total == 0 || index >= total {
            bail!("invalid encrypted chunk sequence");
        }
        if *expected_total.get_or_insert(total) != total {
            bail!("encrypted chunk total changed mid-message");
        }
        if index != next_index {
            bail!("out-of-order encrypted chunk: got {index}, expected {next_index}");
        }
        assembled.extend_from_slice(&plain[8..len]);
        next_index += 1;
        if assembled.len() > MAX_MESSAGE {
            bail!("incoming message exceeds {} MiB", MAX_MESSAGE / 1024 / 1024);
        }
        if index + 1 == total {
            break;
        }
    }

    serde_json::from_slice(&assembled).context("invalid encrypted JSON message")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use snow::Builder;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct TestMessage {
        value: String,
    }

    #[tokio::test]
    async fn noise_round_trip_supports_fragmented_messages() {
        let params = NOISE_PATTERN.parse().unwrap();
        let a = Builder::new(params).generate_keypair().unwrap();
        let params = NOISE_PATTERN.parse().unwrap();
        let b = Builder::new(params).generate_keypair().unwrap();
        let (mut left, mut right) = tokio::io::duplex(2 * MAX_RAW_FRAME);

        let initiator = tokio::spawn(async move {
            let (mut noise, remote, _) = initiator_handshake(&mut left, &a.private).await.unwrap();
            let message = TestMessage {
                value: "x".repeat(180_000),
            };
            send_secure(&mut left, &mut noise, &message).await.unwrap();
            remote
        });
        let responder = tokio::spawn(async move {
            let (mut noise, remote, _) = responder_handshake(&mut right, &b.private).await.unwrap();
            let message: TestMessage = recv_secure(&mut right, &mut noise).await.unwrap();
            assert_eq!(message.value.len(), 180_000);
            remote
        });

        assert_eq!(initiator.await.unwrap(), b.public);
        assert_eq!(responder.await.unwrap(), a.public);
    }
}
