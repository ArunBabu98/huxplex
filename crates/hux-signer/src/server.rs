//! The signer as a process: a [`LocalSigner`] answering on a Unix-domain socket — **G7 · S7**
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D7, D18; ADR-0027 §6).
//!
//! The vote keys and the guard leave the node. The node holds no vote key: it asks this server,
//! over [`crate::wire`], and a compromised node binary still cannot make the validator sign two
//! blocks in one slot, because the guard that refuses it runs here, on its own log (ADR-0014
//! rule 3, its "ideally" taken).
//!
//! # Who may connect (the owner's decision, D18)
//!
//! - **Only the signer's own user.** The socket, [`SOCKET`], lives in a directory that must be
//!   the signer's user's alone: created with mode `0700` if absent, refused if it grants anyone
//!   else any access or belongs to another user. Directory permissions are what every Unix
//!   enforces on `connect`; the socket file itself is also made `0600`.
//! - **One client at a time.** While a connection is open, another is answered
//!   [`Response::Busy`] and closed, so two nodes cannot sign as one validator. A node that is
//!   killed has its socket closed by the kernel at once, so its restart connects at once.
//!
//! A client of the same user can still ask for any vote the guard allows, which includes votes
//! far ahead of the chain: those push the high-water mark up and lock the validator out of
//! voting until a later height. That is the guard's contract (no equivocation, ever), not
//! liveness against its own user, and is recorded in the plan as D18's limit.
//!
//! # Lifetime
//!
//! [`Server::bind`] claims the socket: a live one (another signer answering there) is refused,
//! a stale file left by a killed signer is replaced. [`Server::serve`] then answers until it is
//! stopped ([`Stopper`]) or the log fails. On a log failure it sends the client
//! [`RemoteError::Failed`] and returns the error, and the binary exits: a signer that cannot
//! write ahead must not sign. It needs no graceful shutdown: every vote is written and synced
//! before it is sent ([`crate::store`]), so a kill at any instant loses nothing that left it.

use std::{
    fs::{self, DirBuilder},
    io::{self, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

use hux_crypto::context::Network;
use hux_types::consensus::ValidatorId;

use crate::{
    VoteSigner,
    guard::Slot,
    store::{LocalSigner, SignerError},
    wire::{
        FrameError, MAX_REQUEST_LEN, MAX_RESPONSE_LEN, PROTOCOL_VERSION, RemoteError, Request,
        Response, read_frame, write_frame,
    },
};

/// The socket's file name inside the signer's directory.
pub const SOCKET: &str = "signer.sock";

/// The socket a signer serving `dir` listens on.
pub fn socket_path(dir: &Path) -> PathBuf {
    dir.join(SOCKET)
}

/// Why the server could not start, or stopped.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// The socket directory is not the signer's user's alone, or not a directory.
    #[error("the socket directory {}: {reason}", path.display())]
    Directory { path: PathBuf, reason: String },
    /// Another signer answers on this socket.
    #[error("a signer already answers at {}", .0.display())]
    InUse(PathBuf),
    #[error("the socket: {0}")]
    Io(#[from] io::Error),
    /// The log failed while serving: the signer must stop.
    #[error("the signer's log failed: {0}")]
    Log(SignerError),
}

/// What the accept loop and a session share.
#[derive(Default)]
struct Shared {
    /// A session is open: another connection is answered `Busy`.
    busy: AtomicBool,
    /// [`Stopper::stop`] was called.
    stopping: AtomicBool,
    /// The open session's stream, so a stop can end it.
    session: Mutex<Option<UnixStream>>,
    /// The log failure that ended a session, which ends the server.
    failure: Mutex<Option<SignerError>>,
}

/// A signer bound to its socket. See the module documentation.
pub struct Server {
    listener: UnixListener,
    socket: PathBuf,
    network: Network,
    voter: ValidatorId,
    signer: Arc<Mutex<LocalSigner>>,
    shared: Arc<Shared>,
}

/// Stops a serving [`Server`] from another thread: its open session is ended, and
/// [`Server::serve`] returns.
#[derive(Clone)]
pub struct Stopper {
    socket: PathBuf,
    shared: Arc<Shared>,
}

impl Stopper {
    pub fn stop(&self) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        if let Some(session) = lock(&self.shared.session).as_ref() {
            let _ = session.shutdown(std::net::Shutdown::Both);
        }
        // Wakes the accept loop, which then sees `stopping`.
        let _ = UnixStream::connect(&self.socket);
    }
}

/// A mutex's contents, whether or not a holder panicked: the shared state is flags and
/// streams, each valid at every instant. (The signer's own mutex is not taken this way.)
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Server {
    /// Claims the socket in `dir` for `signer`. See the module documentation for the checks.
    pub fn bind(dir: &Path, signer: LocalSigner) -> Result<Server, ServerError> {
        let refuse = |reason: &str| ServerError::Directory {
            path: dir.to_path_buf(),
            reason: reason.to_string(),
        };
        if !dir.exists() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() {
            return Err(refuse("not a directory"));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(refuse(&format!(
                "mode {:o} grants others access; it must be 0700",
                meta.mode() & 0o777
            )));
        }

        let socket = socket_path(dir);
        if let Ok(existing) = fs::symlink_metadata(&socket) {
            if UnixStream::connect(&socket).is_ok() {
                return Err(ServerError::InUse(socket));
            }
            if !existing.file_type().is_socket() {
                return Err(refuse(&format!("{SOCKET} exists and is not a socket")));
            }
            // A killed signer's socket: nothing answers there.
            fs::remove_file(&socket)?;
        }
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        // The socket just bound is this process's user's; the directory must be too.
        if fs::metadata(&socket)?.uid() != meta.uid() {
            let _ = fs::remove_file(&socket);
            return Err(refuse("it belongs to another user"));
        }
        Ok(Server {
            listener,
            socket,
            network: signer.network(),
            voter: signer.voter(),
            signer: Arc::new(Mutex::new(signer)),
            shared: Arc::default(),
        })
    }

    /// The socket this server listens on.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// A handle that stops [`Self::serve`].
    pub fn stopper(&self) -> Stopper {
        Stopper {
            socket: self.socket.clone(),
            shared: self.shared.clone(),
        }
    }

    /// Answers clients, one at a time, until stopped or until the log fails. Returns the signer
    /// once its last session has ended (so its log is closed by dropping it), or the failure.
    /// The socket file is removed either way.
    pub fn serve(self) -> Result<LocalSigner, ServerError> {
        let mut session: Option<JoinHandle<()>> = None;
        for incoming in self.listener.incoming() {
            if self.shared.stopping.load(Ordering::SeqCst) {
                break;
            }
            let mut stream = match incoming {
                Ok(stream) => stream,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.end(session);
                    return Err(error.into());
                }
            };
            if self.shared.busy.swap(true, Ordering::SeqCst) {
                // The frame is a few bytes, within any socket buffer: this does not block.
                let _ = write_frame(&mut stream, &Response::Busy, MAX_RESPONSE_LEN);
                continue;
            }
            // The previous session has ended (`busy` was clear): collect its thread.
            if let Some(done) = session.take() {
                let _ = done.join();
            }
            *lock(&self.shared.session) = stream.try_clone().ok();
            let (signer, shared) = (self.signer.clone(), self.shared.clone());
            let (network, voter, socket) = (self.network, self.voter, self.socket.clone());
            session = Some(thread::spawn(move || {
                if let Err(failure) = converse(stream, &signer, network, voter) {
                    *lock(&shared.failure) = Some(failure);
                    shared.stopping.store(true, Ordering::SeqCst);
                    let _ = UnixStream::connect(&socket);
                }
                *lock(&shared.session) = None;
                shared.busy.store(false, Ordering::SeqCst);
            }));
        }
        self.end(session);
        if let Some(failure) = lock(&self.shared.failure).take() {
            return Err(ServerError::Log(failure));
        }
        let signer = Arc::try_unwrap(self.signer)
            .ok()
            .expect("every session has ended")
            .into_inner()
            .map_err(|_| ServerError::Log(SignerError::Corrupt("a session panicked".into())))?;
        Ok(signer)
    }

    /// Ends the open session, if any, waits for its thread, and removes the socket file.
    fn end(&self, session: Option<JoinHandle<()>>) {
        if let Some(stream) = lock(&self.shared.session).as_ref() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        if let Some(session) = session {
            let _ = session.join();
        }
        let _ = fs::remove_file(&self.socket);
    }
}

/// One client's session: the greeting, then requests until the client leaves or breaks the
/// protocol. Returns an error only when the log failed, which stops the server.
fn converse(
    mut stream: UnixStream,
    signer: &Mutex<LocalSigner>,
    network: Network,
    voter: ValidatorId,
) -> Result<(), SignerError> {
    match read_frame::<Request>(&mut stream, MAX_REQUEST_LEN) {
        Ok(Request::Hello {
            version,
            network: asked,
            voter: expected,
        }) => {
            let mismatch = if version != PROTOCOL_VERSION {
                Some(format!(
                    "protocol version {version}; this signer speaks {PROTOCOL_VERSION}"
                ))
            } else if asked != network.code() {
                Some(format!(
                    "network code {asked}; this signer signs on {network}"
                ))
            } else if expected != voter {
                Some(format!(
                    "another validator; this signer signs for {voter:?}"
                ))
            } else {
                None
            };
            if let Some(why) = mismatch {
                let _ = write_frame(&mut stream, &Response::Mismatch(why), MAX_RESPONSE_LEN);
                return Ok(());
            }
            if write_frame(&mut stream, &Response::Hello { voter }, MAX_RESPONSE_LEN).is_err() {
                return Ok(());
            }
        }
        // Anything but a greeting first, or a broken frame: the connection ends.
        _ => return Ok(()),
    }

    loop {
        let request = match read_frame::<Request>(&mut stream, MAX_REQUEST_LEN) {
            Ok(request) => request,
            // The client left (end of stream), or sent a frame that is not one request.
            Err(FrameError::Io(_) | FrameError::TooLong { .. } | FrameError::Codec(_)) => {
                return Ok(());
            }
        };
        let answer = {
            let mut signer = signer.lock().map_err(|_| {
                SignerError::Corrupt("a session panicked holding the signer".into())
            })?;
            match request {
                Request::Sign {
                    height,
                    round,
                    phase,
                    block_id,
                } => signer
                    .sign(Slot::new(height, round, phase), block_id)
                    .map(Response::Vote),
                Request::SignedAt { height } => signer.signed_at(height).map(Response::Votes),
                // A second greeting is not part of the conversation.
                Request::Hello { .. } => return Ok(()),
            }
        };
        let (response, fatal) = match answer {
            Ok(response) => (response, None),
            Err(error) => match remote(&error) {
                Some(remote) => (Response::Error(remote), None),
                None => (
                    Response::Error(RemoteError::Failed(error.to_string())),
                    Some(error),
                ),
            },
        };
        match write_frame(&mut stream, &response, MAX_RESPONSE_LEN) {
            Ok(()) => {}
            Err(FrameError::TooLong { len, .. }) => {
                let too_large = Response::Error(RemoteError::TooLarge { len });
                if write_frame(&mut stream, &too_large, MAX_RESPONSE_LEN).is_err() {
                    return Ok(());
                }
            }
            // The client left while its answer was made: a vote it asked for is stored, and
            // asking again returns it.
            Err(_) => {
                if fatal.is_none() {
                    return Ok(());
                }
            }
        }
        if let Some(fatal) = fatal {
            let _ = stream.flush();
            return Err(fatal);
        }
    }
}

/// How a signer error crosses the wire, or `None` if it is the log failing (or anything the
/// signer cannot answer and keep signing after), which stops the server.
fn remote(error: &SignerError) -> Option<RemoteError> {
    match error {
        SignerError::Refused(refusal) => Some(RemoteError::Refused(refusal.clone())),
        SignerError::NotRegistered { epoch } => Some(RemoteError::NotRegistered { epoch: *epoch }),
        SignerError::KeyRetired { epoch } => Some(RemoteError::KeyRetired { epoch: *epoch }),
        SignerError::Crypto(why) => Some(RemoteError::Crypto(why.clone())),
        SignerError::Backend(_)
        | SignerError::Corrupt(_)
        | SignerError::BadRegistration(_)
        | SignerError::WrongStore(_)
        | SignerError::KeyMismatch { .. }
        | SignerError::Unavailable(_) => None,
    }
}
