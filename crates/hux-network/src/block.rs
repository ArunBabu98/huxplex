//! The block protocol — **G6 · S5**
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D7, D11, D24).
//!
//! `/huxplex/{network}/block/1.0.0` on libp2p's request-response: a [`BlockRequest`] asks for one
//! block by id, or for up to 64 committed blocks from a height; a [`BlockResponse`] answers. Block
//! bodies travel here, not in gossip, because a 16 MiB block does not fit a 4 MiB gossip envelope
//! (D7). The network name is in the protocol string, so nodes of two networks never even agree
//! on a protocol.
//!
//! # Framing and bounds
//!
//! One request and one response per stream, each the message's canonical encoding and nothing
//! else. The writer's side is then closed by request-response's handler (which closes after the
//! codec writes, so the codec must not close it again), and the reader reads to the end, but never
//! more than one byte past the message's bound ([`MAX_BLOCK_REQUEST_LEN`],
//! [`MAX_BLOCK_RESPONSE_LEN`]), which decoding then refuses: no peer can make a node buffer more
//! than a bound. A request is at most 64 bytes; a response is read only for a request this node
//! sent, at most [`MAX_CONCURRENT_STREAMS`] at once.
//!
//! Bytes that do not decode fail the stream with [`io::ErrorKind::InvalidData`], which the node
//! scores against the peer ([`crate::peers::Offence::BadBlockResponse`]); a response that decodes
//! but does not check (a wrong block, a bad certificate) is the application's to report.

use std::{io, time::Duration};

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use hux_crypto::context::Network;
use hux_types::{
    codec::Codec,
    consensus::{BlockRequest, BlockResponse, MAX_BLOCK_REQUEST_LEN, MAX_BLOCK_RESPONSE_LEN},
};
use libp2p::{StreamProtocol, request_response};

/// How long a request may wait for its response: a full batch can be tens of MiB.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Streams open at once on one connection, in each direction.
pub const MAX_CONCURRENT_STREAMS: usize = 8;

/// The protocol's name on `network`.
pub fn protocol(network: Network) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/huxplex/{network}/block/1.0.0"))
        .expect("a well-formed protocol name")
}

/// The request-response configuration: the timeout and the stream limit above.
pub fn config() -> request_response::Config {
    request_response::Config::default()
        .with_request_timeout(REQUEST_TIMEOUT)
        .with_max_concurrent_streams(MAX_CONCURRENT_STREAMS)
}

/// Frames block-protocol messages with the canonical codec.
#[derive(Clone, Copy, Debug, Default)]
pub struct BlockCodec;

/// Reads a whole stream, but never more than one byte past `max`: a longer message stops there,
/// and decoding refuses it by its bound (`CodecError::TooLarge`), so the length is checked once,
/// in the codec, and no peer can make the node buffer more than a bound.
async fn read_bounded<T: AsyncRead + Unpin + Send>(io: &mut T, max: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    io.take(max as u64 + 1).read_to_end(&mut bytes).await?;
    Ok(bytes)
}

fn decode<M: Codec>(bytes: &[u8]) -> io::Result<M> {
    M::decode(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// Writes a message. Closing is the handler's: a second close of a finished QUIC send stream is
/// an error ("closed stream").
async fn write_all<T: AsyncWrite + Unpin + Send>(io: &mut T, bytes: Vec<u8>) -> io::Result<()> {
    io.write_all(&bytes).await?;
    io.flush().await
}

impl request_response::Codec for BlockCodec {
    type Protocol = StreamProtocol;
    type Request = BlockRequest;
    type Response = BlockResponse;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<BlockRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        decode(&read_bounded(io, MAX_BLOCK_REQUEST_LEN).await?)
    }

    async fn read_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<BlockResponse>
    where
        T: AsyncRead + Unpin + Send,
    {
        decode(&read_bounded(io, MAX_BLOCK_RESPONSE_LEN).await?)
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: BlockRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_all(io, request.encode()).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        response: BlockResponse,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_all(io, response.encode()).await
    }
}

#[cfg(test)]
mod tests {
    //! The codec's bounds and refusals, without a network.

    use futures::{executor::block_on, io::Cursor};
    use hux_types::consensus::BlockId;
    use request_response::Codec as _;

    use super::*;

    fn protocol() -> StreamProtocol {
        super::protocol(Network::Testnet)
    }

    #[test]
    fn a_request_round_trips_through_the_codec() {
        let request = BlockRequest::GetCommitted { from: 9, max: 64 };
        let mut wire = Cursor::new(Vec::new());
        block_on(BlockCodec.write_request(&protocol(), &mut wire, request)).unwrap();
        let mut read = Cursor::new(wire.into_inner());
        assert_eq!(
            block_on(BlockCodec.read_request(&protocol(), &mut read)).unwrap(),
            request
        );
    }

    #[test]
    fn bytes_past_the_bound_are_refused_as_invalid_data() {
        let mut long = Cursor::new(vec![1; MAX_BLOCK_REQUEST_LEN + 1]);
        let error = block_on(BlockCodec.read_request(&protocol(), &mut long)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn bytes_that_do_not_decode_are_refused_as_invalid_data() {
        let mut trailing = BlockRequest::GetBlock(BlockId([1; 32])).encode();
        trailing.push(0);
        for bad in [vec![], vec![9, 9], trailing] {
            let error =
                block_on(BlockCodec.read_request(&protocol(), &mut Cursor::new(bad))).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        let error =
            block_on(BlockCodec.read_response(&protocol(), &mut Cursor::new(vec![7]))).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn the_protocol_names_its_network() {
        assert_eq!(protocol().as_ref(), "/huxplex/testnet/block/1.0.0");
        assert_ne!(
            super::protocol(Network::Mainnet).as_ref(),
            protocol().as_ref()
        );
    }
}
