//! The signer's wire protocol — **G7 · S7**
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D7, D18; ADR-0027 §6).
//!
//! The node and its signer process talk over one Unix-domain stream socket, request then
//! response, one at a time. The protocol carries exactly [`VoteSigner`](crate::VoteSigner)'s two
//! calls and a greeting: nothing that reaches a key, imports one, or moves the guard.
//!
//! # Framing
//!
//! Each message is a **frame**: its length as a big-endian `u32`, then that many bytes, the
//! message in the canonical encoding ([`hux_types::codec`], ADR-0011). A request is at most
//! [`MAX_REQUEST_LEN`] bytes and a response at most [`MAX_RESPONSE_LEN`]; a longer frame, a
//! message that does not decode canonically, or a stream that ends mid-frame ends the
//! connection. The bound is read before the body, so neither side ever allocates for a length it
//! will refuse.
//!
//! # The conversation
//!
//! | Request | Response |
//! |---|---|
//! | [`Request::Hello`], first and once | [`Response::Hello`] with the signer's validator, or [`Response::Mismatch`] and the end of the connection |
//! | [`Request::Sign`] | [`Response::Vote`], or [`Response::Error`] |
//! | [`Request::SignedAt`] | [`Response::Votes`], or [`Response::Error`] |
//!
//! A connection made while another is open is answered [`Response::Busy`] and closed (D18: one
//! client at a time). Any other request first, or a second `Hello`, ends the connection.
//!
//! # Versioning
//!
//! [`Request::Hello`] carries [`PROTOCOL_VERSION`]; a signer answers any other with
//! `Mismatch`. Like the signer's log format, the protocol is local: never hashed, never on the
//! peer-to-peer network, so a new version needs only a node and a signer of the same build.

use std::io::{self, Read, Write};

use hux_types::{
    codec::{CodecError, from_canonical, to_canonical},
    consensus::{BlockId, ValidatorId, Vote, VotePhase},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::guard::SignRefusal;

/// The protocol version a [`Request::Hello`] names. Version 1 is this module's.
pub const PROTOCOL_VERSION: u16 = 1;

/// The longest request frame: a request is a few dozen bytes.
pub const MAX_REQUEST_LEN: usize = 1024;

/// The longest response frame, 16 MiB: room for some 6,000 votes in one [`Response::Votes`],
/// which is more rounds at one height than any live chain reaches. A signer whose answer would
/// be longer answers [`RemoteError::TooLarge`] instead.
pub const MAX_RESPONSE_LEN: usize = 16 * 1024 * 1024;

/// What the node asks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// The greeting: the protocol version, and the network (its wire code) and validator the
    /// node expects its signer to sign for. A signer for any other answers `Mismatch`.
    Hello {
        version: u16,
        network: u8,
        voter: ValidatorId,
    },
    /// [`VoteSigner::sign`](crate::VoteSigner::sign) of `block_id` at the slot
    /// `(height, round, phase)`.
    Sign {
        height: u64,
        round: u32,
        phase: VotePhase,
        block_id: BlockId,
    },
    /// [`VoteSigner::signed_at`](crate::VoteSigner::signed_at) `height`.
    SignedAt { height: u64 },
}

/// What the signer answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    /// The greeting accepted: the validator this signer signs for.
    Hello { voter: ValidatorId },
    /// The greeting refused: another version, network or validator. The connection ends.
    Mismatch(String),
    /// Another client holds the signer. The connection ends.
    Busy,
    /// The vote signed, or the one already signed for that slot and block.
    Vote(Vote),
    /// The votes kept at the height asked, in slot order.
    Votes(Vec<Vote>),
    /// The request's answer is no vote.
    Error(RemoteError),
}

/// Why a request got no vote, as it crosses the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum RemoteError {
    /// The guard refused: the answer to a request, not a fault.
    #[error(transparent)]
    Refused(SignRefusal),
    #[error("epoch {epoch} is not registered")]
    NotRegistered { epoch: u64 },
    #[error("epoch {epoch}'s key is retired")]
    KeyRetired { epoch: u64 },
    #[error("signing failed: {0}")]
    Crypto(String),
    /// The answer would exceed [`MAX_RESPONSE_LEN`].
    #[error("the answer would be {len} bytes, past the {MAX_RESPONSE_LEN}-byte frame")]
    TooLarge { len: usize },
    /// The signer's log failed. The signer stops after sending this.
    #[error("the signer's log failed: {0}")]
    Failed(String),
}

/// Why a frame could not be read.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The stream failed, timed out, or ended (`UnexpectedEof`, also mid-frame).
    #[error("the stream: {0}")]
    Io(#[from] io::Error),
    /// The length prefix is past the bound for this direction.
    #[error("a {len}-byte frame, past the {max}-byte bound")]
    TooLong { len: usize, max: usize },
    /// The body is not one canonical message.
    #[error("not a canonical message: {0}")]
    Codec(#[from] CodecError),
}

/// Writes `message` as one frame and flushes it. A message longer than `max` is not written
/// ([`FrameError::TooLong`]).
pub fn write_frame<T: Serialize>(
    stream: &mut impl Write,
    message: &T,
    max: usize,
) -> Result<(), FrameError> {
    let body = to_canonical(message);
    if body.len() > max {
        return Err(FrameError::TooLong {
            len: body.len(),
            max,
        });
    }
    // The bound is at most 16 MiB, so the length fits a u32.
    let len = u32::try_from(body.len()).expect("a bounded frame fits a u32");
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}

/// Reads one frame of at most `max` bytes and decodes it canonically. The length is checked
/// before anything is allocated for the body.
pub fn read_frame<T: Serialize + DeserializeOwned>(
    stream: &mut impl Read,
    max: usize,
) -> Result<T, FrameError> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix)?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > max {
        return Err(FrameError::TooLong { len, max });
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(from_canonical(&body, max)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_round_trips_and_its_bound_is_read_first() {
        let request = Request::Sign {
            height: 7,
            round: 2,
            phase: VotePhase::Commit,
            block_id: BlockId([9; 32]),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &request, MAX_REQUEST_LEN).unwrap();
        assert_eq!(&bytes[..4], &((bytes.len() - 4) as u32).to_be_bytes());
        let back: Request = read_frame(&mut bytes.as_slice(), MAX_REQUEST_LEN).unwrap();
        assert_eq!(back, request);

        // A prefix past the bound is refused before any body is read or allocated.
        let huge = u32::MAX.to_be_bytes();
        assert!(matches!(
            read_frame::<Request>(&mut huge.as_slice(), MAX_REQUEST_LEN),
            Err(FrameError::TooLong { .. })
        ));
        // A stream that ends mid-frame is an I/O error, not a message.
        let cut = &bytes[..bytes.len() - 1];
        assert!(matches!(
            read_frame::<Request>(&mut &cut[..], MAX_REQUEST_LEN),
            Err(FrameError::Io(_))
        ));
        // A body with a trailing byte is not canonical.
        let mut padded = bytes.clone();
        padded.push(0);
        let len = (padded.len() - 4) as u32;
        padded[..4].copy_from_slice(&len.to_be_bytes());
        assert!(matches!(
            read_frame::<Request>(&mut padded.as_slice(), MAX_REQUEST_LEN),
            Err(FrameError::Codec(_))
        ));
        // A message past the bound is not written.
        assert!(matches!(
            write_frame(&mut Vec::new(), &request, 3),
            Err(FrameError::TooLong { .. })
        ));
    }
}
