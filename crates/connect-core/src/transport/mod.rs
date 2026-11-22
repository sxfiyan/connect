use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use byteorder::{BigEndian, ByteOrder};

use crate::error::{ConnectError, Result};
use crate::protocol::Message;

pub const HEARTBEAT_INTERVAL_SECS: u64 = 8;
pub const HEARTBEAT_TIMEOUT_SECS: u64 = 16;
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024; // 16 MB

pub struct FramedStream<S> {
    stream: S,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FramedStream<S> {
    pub fn new(stream: S) -> Self {
        Self { stream }
    }

    pub async fn send_msg(&mut self, msg: &Message) -> Result<()> {
        let bytes = msg.to_bytes()?;
        let len = bytes.len() as u32;
        let mut header = [0u8; 4];
        BigEndian::write_u32(&mut header, len);

        self.stream.write_all(&header).await?;
        self.stream.write_all(&bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn recv_msg(&mut self) -> Result<Message> {
        let mut header = [0u8; 4];
        self.stream.read_exact(&mut header).await?;
        let len = BigEndian::read_u32(&header) as usize;

        if len > MAX_FRAME_SIZE {
            return Err(ConnectError::Protocol(format!(
                "Frame size {} exceeds maximum {}",
                len, MAX_FRAME_SIZE
            )));
        }

        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf).await?;
        let msg = Message::from_bytes(&buf)?;
        Ok(msg)
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
}
