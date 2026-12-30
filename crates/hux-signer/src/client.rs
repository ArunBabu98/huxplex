//! [`RemoteSigner`]: the node's side of the signer process — **G7 · S7**
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D7, D18; ADR-0027 §6).
//!
//! A [`VoteSigner`] like [`crate::LocalSigner`], so the engine cannot tell them apart, except in
//! one way: the process may not answer. The node then gets [`SignerError::Unavailable`], skips
//! the vote and asks again later (the owner's decision, D18). That is safe because of the guard's
//! second rule: if the request did reach the signer and was recorded before the answer was lost,
//! asking again for the same slot and block returns the **stored** vote, and any other block
//! there is refused. No outcome of a lost answer is a second signature.
//!
//! # The connection
//!
//! One stream, opened on first use and greeted with the network and validator this node expects
//! ([`Request::Hello`]). A signer for another validator or network is
//! [`SignerError::WrongStore`], a configuration error the node does not survive. Any failure on
//! the stream (the signer killed or restarting, a timeout, a malformed answer) drops it and is
//! `Unavailable`; the next call connects afresh. So a restarted signer is found again without the
//! node doing anything, and a late answer to an abandoned request can never be read as the
//! answer to a new one.
//!
//! Each call waits at most the [`RemoteSigner`]'s timeout for its answer ([`DEFAULT_TIMEOUT`]):
//! a signature and an fsync take milliseconds, so a signer that takes longer is treated as gone.

use std::{
    cell::RefCell,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Duration,
};

use hux_crypto::context::Network;
use hux_types::consensus::{BlockId, ValidatorId, Vote};

use crate::{
    VoteSigner,
    guard::Slot,
    store::SignerError,
    wire::{
        FrameError, MAX_REQUEST_LEN, MAX_RESPONSE_LEN, PROTOCOL_VERSION, RemoteError, Request,
        Response, read_frame, write_frame,
    },
};

/// How long a call waits for the signer's answer, by default.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// A signer in another process, reached on its Unix-domain socket. See the module documentation.
#[derive(Debug)]
pub struct RemoteSigner {
    socket: PathBuf,
    network: Network,
    voter: ValidatorId,
    timeout: Duration,
    /// The open connection, if any. In a cell because [`VoteSigner::signed_at`] reads through
    /// `&self`, and a failed read must drop the connection as a failed `sign` does: the one
    /// stream is never left with an answer pending that the next call would mistake for its own.
    stream: RefCell<Option<UnixStream>>,
}

impl RemoteSigner {
    /// A client of the signer at `socket`, for `voter` on `network`, that has not connected yet:
    /// it connects and greets on its first request, as it reconnects after a lost connection.
    /// What a node starts with, so that it starts whether or not its signer is up yet (D18: an
    /// absent signer costs time, never the node). A signer for another validator is still found
    /// at that first request, and stops the engine then ([`SignerError::WrongStore`]).
    pub fn new(
        socket: impl Into<PathBuf>,
        network: Network,
        voter: ValidatorId,
        timeout: Duration,
    ) -> RemoteSigner {
        RemoteSigner {
            socket: socket.into(),
            network,
            voter,
            timeout,
            stream: RefCell::new(None),
        }
    }

    /// Connects to the signer at `socket` and greets it, expecting it to sign for `voter` on
    /// `network`; each later call waits at most `timeout`. Fails now, rather than at the first
    /// vote, if the signer is unreachable ([`SignerError::Unavailable`]) or signs for another
    /// ([`SignerError::WrongStore`]).
    pub fn connect(
        socket: impl Into<PathBuf>,
        network: Network,
        voter: ValidatorId,
        timeout: Duration,
    ) -> Result<RemoteSigner, SignerError> {
        let signer = RemoteSigner::new(socket, network, voter, timeout);
        let stream = signer.open()?;
        *signer.stream.borrow_mut() = Some(stream);
        Ok(signer)
    }

    /// The socket this client reaches its signer on.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The validator this client expects its signer to sign for.
    pub fn voter(&self) -> ValidatorId {
        self.voter
    }

    /// A new connection, greeted.
    fn open(&self) -> Result<UnixStream, SignerError> {
        let unavailable = |e: &dyn std::fmt::Display| SignerError::Unavailable(e.to_string());
        let mut stream = UnixStream::connect(&self.socket).map_err(|e| unavailable(&e))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .and_then(|()| stream.set_write_timeout(Some(self.timeout)))
            .map_err(|e| unavailable(&e))?;
        let hello = Request::Hello {
            version: PROTOCOL_VERSION,
            network: self.network.code(),
            voter: self.voter,
        };
        write_frame(&mut stream, &hello, MAX_REQUEST_LEN).map_err(|e| unavailable(&e))?;
        match read_frame::<Response>(&mut stream, MAX_RESPONSE_LEN) {
            Ok(Response::Hello { voter }) if voter == self.voter => Ok(stream),
            Ok(Response::Hello { voter }) => Err(SignerError::WrongStore(format!(
                "the signer signs for {voter:?}, not {:?}",
                self.voter
            ))),
            Ok(Response::Mismatch(why)) => Err(SignerError::WrongStore(why)),
            Ok(Response::Busy) => Err(SignerError::Unavailable(
                "another client holds the signer".into(),
            )),
            Ok(other) => Err(SignerError::Unavailable(format!(
                "the signer answered the greeting with {other:?}"
            ))),
            Err(error) => Err(unavailable(&error)),
        }
    }

    /// Sends `request` on the open connection (opening one first if there is none) and reads its
    /// answer. Any failure drops the connection, so the next call starts on a fresh one.
    fn call(&self, request: &Request) -> Result<Response, SignerError> {
        let mut slot = self.stream.borrow_mut();
        if slot.is_none() {
            *slot = Some(self.open()?);
        }
        let stream = slot.as_mut().expect("opened above");
        let answer: Result<Response, FrameError> = write_frame(stream, request, MAX_REQUEST_LEN)
            .and_then(|()| read_frame(stream, MAX_RESPONSE_LEN));
        answer.map_err(|error| {
            *slot = None;
            SignerError::Unavailable(error.to_string())
        })
    }

    /// Drops the connection: the signer's answer could not be trusted to belong to the request.
    fn drop_connection(&self) {
        *self.stream.borrow_mut() = None;
    }

    /// An answer that is not one the request allows: the connection is dropped.
    fn unexpected(&self, what: &str, response: &Response) -> SignerError {
        self.drop_connection();
        SignerError::Unavailable(format!("the signer answered {what} with {response:?}"))
    }

    /// The error a remote refusal or failure is, here.
    fn remote(&self, error: RemoteError) -> SignerError {
        match error {
            RemoteError::Refused(refusal) => SignerError::Refused(refusal),
            RemoteError::NotRegistered { epoch } => SignerError::NotRegistered { epoch },
            RemoteError::KeyRetired { epoch } => SignerError::KeyRetired { epoch },
            RemoteError::Crypto(why) => SignerError::Crypto(why),
            // An answer that did not fit, or a signer that stops after this answer: no vote
            // now, and the next call finds out whether a signer is back.
            RemoteError::TooLarge { .. } | RemoteError::Failed(_) => {
                self.drop_connection();
                SignerError::Unavailable(error.to_string())
            }
        }
    }
}

impl VoteSigner for RemoteSigner {
    fn sign(&mut self, slot: Slot, block_id: BlockId) -> Result<Vote, SignerError> {
        let request = Request::Sign {
            height: slot.height,
            round: slot.round,
            phase: slot.phase,
            block_id,
        };
        match self.call(&request)? {
            Response::Vote(vote) => {
                let asked = vote.voter == self.voter
                    && Slot::new(vote.height, vote.round, vote.phase) == slot
                    && vote.block_id == block_id;
                if asked {
                    Ok(vote)
                } else {
                    // A signer that answers for another slot or block is broken, not absent.
                    self.drop_connection();
                    Err(SignerError::Corrupt(format!(
                        "asked for {slot:?} and {block_id:?}, the signer returned {vote:?}"
                    )))
                }
            }
            Response::Error(error) => Err(self.remote(error)),
            other => Err(self.unexpected("a signing request", &other)),
        }
    }

    fn signed_at(&self, height: u64) -> Result<Vec<Vote>, SignerError> {
        match self.call(&Request::SignedAt { height })? {
            Response::Votes(votes) => {
                let ours = votes
                    .iter()
                    .all(|vote| vote.voter == self.voter && vote.height == height);
                if ours {
                    Ok(votes)
                } else {
                    self.drop_connection();
                    Err(SignerError::Corrupt(format!(
                        "asked for height {height}'s votes, the signer returned others"
                    )))
                }
            }
            Response::Error(error) => Err(self.remote(error)),
            other => Err(self.unexpected("a read", &other)),
        }
    }
}
