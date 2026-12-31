//! **G7 · S7** — the signer behind its socket ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! D7, D18; ADR-0027 §6), served in this process so each property can be set up exactly. The
//! process itself, killed, is `tests/process.rs`.
//!
//! | Property | Test |
//! |---|---|
//! | the remote signer answers as the local one: a new vote, the stored vote again, each refusal by name, the kept votes | `a_remote_signer_answers_as_the_local_one` |
//! | one client at a time; a closed connection frees the signer at once (D18) | `one_client_at_a_time` |
//! | the greeting names the validator, network and version; a mismatch is `WrongStore`, and the signer serves on | `the_greeting_names_the_validator_and_network` |
//! | the socket directory is the owner's alone: created `0700`, refused if open to others or not a directory; the socket `0600` (D18) | `the_socket_directory_is_the_owners_alone` |
//! | a live socket is refused, a stale one replaced | `a_live_socket_is_refused_and_a_stale_one_replaced` |
//! | a malformed, oversized or out-of-order frame ends that connection and spares the signer | `a_broken_conversation_ends_the_connection_not_the_signer` |
//! | a stopped signer is `Unavailable`; restarted, it is found again, and the vote asked again is the stored one | `an_unreachable_signer_is_found_again_and_resends` |
//! | a signer that does not answer in time is `Unavailable` within the timeout | `a_silent_signer_is_unavailable_within_the_timeout` |
//! | a client made before its signer exists (`RemoteSigner::new`, what a node starts with): `Unavailable` until the signer is served, then it signs | `a_client_made_before_its_signer_finds_it_later` |
//! | a signer whose answer is not what was asked (another validator, slot or block; another height's votes) is `Corrupt`, and its connection dropped | `a_signer_answering_what_was_not_asked_is_corrupt` |

mod common;

use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use common::*;
use hux_crypto::context::Network;
use hux_signer::{
    LocalSigner, RemoteSigner, Server, ServerError, SignRefusal, SignerError, Slot, Stopper,
    VoteSigner,
    server::socket_path,
    wire::{MAX_REQUEST_LEN, PROTOCOL_VERSION, Request, Response, read_frame, write_frame},
};
use hux_types::consensus::{BlockId, ValidatorId, VotePhase};

const TIMEOUT: Duration = Duration::from_secs(2);

/// A server for `signer` on the directory `s` inside `dir`, serving in a thread.
struct Serving {
    stopper: Stopper,
    socket: std::path::PathBuf,
    thread: JoinHandle<Result<LocalSigner, ServerError>>,
}

impl Serving {
    fn start(dir: &Path, signer: LocalSigner) -> Serving {
        let server = Server::bind(&dir.join("s"), signer).unwrap();
        let (stopper, socket) = (server.stopper(), server.socket().to_path_buf());
        Serving {
            stopper,
            socket,
            thread: thread::spawn(move || server.serve()),
        }
    }

    /// Stops the server and returns its signer, its log still open.
    fn stop(self) -> LocalSigner {
        self.stopper.stop();
        self.thread.join().unwrap().unwrap()
    }
}

fn voter() -> ValidatorId {
    registration().validator_id()
}

fn client(socket: &Path) -> RemoteSigner {
    RemoteSigner::connect(socket, NET, voter(), TIMEOUT).unwrap()
}

fn slot(height: u64, round: u32, phase: VotePhase) -> Slot {
    Slot::new(height, round, phase)
}

#[test]
fn a_remote_signer_answers_as_the_local_one() {
    let dir = TempDir::new("eq");
    let serving = Serving::start(dir.path(), signer_with(dir.path(), 0..EPOCHS));
    let mut remote = client(&serving.socket);

    let at = slot(3, 0, VotePhase::Prepare);
    let vote = remote.sign(at, BlockId([1; 32])).unwrap();
    assert_eq!(
        (vote.voter, vote.height, vote.block_id),
        (voter(), 3, BlockId([1; 32]))
    );
    // The identical request: the stored vote, byte for byte.
    assert_eq!(remote.sign(at, BlockId([1; 32])).unwrap(), vote);
    // Another block there: refused by name, the refusal intact across the wire.
    assert_eq!(
        remote.sign(at, BlockId([2; 32])),
        Err(SignerError::Refused(SignRefusal::Conflicting {
            slot: at,
            signed: BlockId([1; 32]),
        }))
    );
    assert_eq!(
        remote.sign(slot(2, 0, VotePhase::Commit), BlockId([1; 32])),
        Err(SignerError::Refused(SignRefusal::NotAdvancing {
            requested: slot(2, 0, VotePhase::Commit),
            high_water: at,
        }))
    );
    let commit = remote
        .sign(slot(3, 0, VotePhase::Commit), BlockId([1; 32]))
        .unwrap();
    assert_eq!(
        remote.signed_at(3).unwrap(),
        vec![vote.clone(), commit.clone()]
    );
    assert_eq!(remote.signed_at(9).unwrap(), vec![]);
    drop(remote);

    // The log holds exactly what the client was given.
    let local = serving.stop();
    assert_eq!(local.signed_at(3).unwrap(), vec![vote, commit]);
    assert_eq!(local.high_water(), Some(slot(3, 0, VotePhase::Commit)));
}

/// The signer's answer to a greeting as `voter` on `network`, retrying within `deadline`
/// while it is `Busy`: a closed connection's session ends a moment after its client sees it close.
fn greet(
    socket: &Path,
    network: Network,
    voter: ValidatorId,
    deadline: Duration,
) -> Result<RemoteSigner, SignerError> {
    let end = Instant::now() + deadline;
    loop {
        match RemoteSigner::connect(socket, network, voter, TIMEOUT) {
            Err(SignerError::Unavailable(_)) if Instant::now() < end => {
                thread::sleep(Duration::from_millis(5));
            }
            answer => return answer,
        }
    }
}

/// Connects within `deadline`, retrying while the signer answers `Busy`.
fn connect_within(socket: &Path, deadline: Duration) -> RemoteSigner {
    greet(socket, NET, voter(), deadline).unwrap_or_else(|error| panic!("never connected: {error}"))
}

#[test]
fn one_client_at_a_time() {
    let dir = TempDir::new("one");
    let serving = Serving::start(dir.path(), signer_with(dir.path(), 0..EPOCHS));
    let mut first = client(&serving.socket);
    // While the first is connected, a second is turned away, by name.
    match RemoteSigner::connect(&serving.socket, NET, voter(), TIMEOUT) {
        Err(SignerError::Unavailable(why)) => assert!(why.contains("another client"), "{why}"),
        other => panic!("a second client was let in: {other:?}"),
    }
    // The first is unaffected.
    first
        .sign(slot(1, 0, VotePhase::Prepare), BlockId([1; 32]))
        .unwrap();
    // Closed, it frees the signer at once: the second gets in well within a second.
    drop(first);
    let mut second = connect_within(&serving.socket, Duration::from_secs(1));
    second
        .sign(slot(1, 0, VotePhase::Commit), BlockId([1; 32]))
        .unwrap();
    drop(second);
    serving.stop();
}

#[test]
fn the_greeting_names_the_validator_and_network() {
    let dir = TempDir::new("hello");
    let serving = Serving::start(dir.path(), signer_with(dir.path(), 0..EPOCHS));
    let second = Duration::from_secs(1);
    // Another validator.
    let other = ValidatorId([0x99; 32]);
    assert!(matches!(
        greet(&serving.socket, NET, other, second),
        Err(SignerError::WrongStore(why)) if why.contains("another validator")
    ));
    // Another network.
    assert!(matches!(
        greet(&serving.socket, Network::Mainnet, voter(), second),
        Err(SignerError::WrongStore(why)) if why.contains("network")
    ));
    // Another protocol version, on a raw stream.
    let mut raw = connect_raw(&serving.socket);
    let hello = Request::Hello {
        version: PROTOCOL_VERSION + 1,
        network: NET.code(),
        voter: voter(),
    };
    write_frame(&mut raw, &hello, MAX_REQUEST_LEN).unwrap();
    let answer: Response = read_frame(&mut raw, 1 << 20).unwrap();
    assert!(matches!(answer, Response::Mismatch(why) if why.contains("version")));
    drop(raw);
    // The right greeting is still served.
    let mut remote = connect_within(&serving.socket, second);
    remote
        .sign(slot(1, 0, VotePhase::Prepare), BlockId([1; 32]))
        .unwrap();
    drop(remote);
    serving.stop();
}

#[test]
fn the_socket_directory_is_the_owners_alone() {
    let dir = TempDir::new("perm");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;

    // Absent: created owner-only, the socket owner-only too.
    let serving = Serving::start(dir.path(), signer_with(dir.path(), 0..1));
    assert_eq!(mode(&dir.path().join("s")), 0o700);
    assert_eq!(mode(&serving.socket), 0o600);
    let signer = serving.stop();
    assert!(
        !socket_path(&dir.path().join("s")).exists(),
        "the socket is removed on stop"
    );

    // Open to the group or to others: refused, before anything is bound.
    let open = dir.path().join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o750)).unwrap();
    let Err(ServerError::Directory { reason, .. }) = Server::bind(&open, signer) else {
        panic!("a directory open to the group was accepted");
    };
    assert!(reason.contains("0700"), "{reason}");
    assert!(!socket_path(&open).exists());

    // Not a directory at all.
    let file = dir.path().join("file");
    fs::write(&file, b"").unwrap();
    let signer = LocalSigner::open(dir.path().join("signer.redb"), NET, registration()).unwrap();
    assert!(matches!(
        Server::bind(&file, signer),
        Err(ServerError::Directory { reason, .. }) if reason.contains("not a directory")
    ));
}

#[test]
fn a_live_socket_is_refused_and_a_stale_one_replaced() {
    let dir = TempDir::new("live");
    let serving = Serving::start(dir.path(), signer_with(dir.path(), 0..1));
    // A second signer on the same directory (another log): the socket answers, so it is taken.
    let other = TempDir::new("live2");
    let second = signer_with(other.path(), 0..1);
    assert!(matches!(
        Server::bind(&dir.path().join("s"), second),
        Err(ServerError::InUse(_))
    ));
    let signer = serving.stop();

    // A killed signer's socket: the file is there and nothing answers. It is replaced.
    let socket = socket_path(&dir.path().join("s"));
    drop(UnixListener::bind(&socket).unwrap());
    assert!(socket.exists());
    let serving = Serving::start(dir.path(), signer);
    client(&serving.socket);
    serving.stop();
}

/// Whether the server closed `stream`: a read returns end of stream (or a reset) within the
/// timeout [`connect_raw`] set. It is set there, not here: macOS refuses to set a timeout on a
/// socket its peer has already shut down (`EINVAL`), which is exactly the case to detect.
fn closed(stream: &mut UnixStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(stream.read(&mut byte), Ok(0) | Err(_))
}

#[test]
fn a_broken_conversation_ends_the_connection_not_the_signer() {
    let dir = TempDir::new("broken");
    let serving = Serving::start(dir.path(), signer_with(dir.path(), 0..EPOCHS));
    let socket = serving.socket.clone();
    let hello = Request::Hello {
        version: PROTOCOL_VERSION,
        network: NET.code(),
        voter: voter(),
    };
    let greeted = || {
        let mut stream = connect_raw(&socket);
        write_frame(&mut stream, &hello, MAX_REQUEST_LEN).unwrap();
        let answer: Response = read_frame(&mut stream, 1 << 20).unwrap();
        assert_eq!(answer, Response::Hello { voter: voter() });
        stream
    };

    // A request before the greeting.
    let mut stream = connect_raw(&socket);
    let sign = Request::Sign {
        height: 1,
        round: 0,
        phase: VotePhase::Prepare,
        block_id: BlockId([1; 32]),
    };
    write_frame(&mut stream, &sign, MAX_REQUEST_LEN).unwrap();
    assert!(
        closed(&mut stream),
        "a request before the greeting was answered"
    );
    // A length past the bound, after a greeting.
    let mut stream = greeted();
    stream.write_all(&u32::MAX.to_be_bytes()).unwrap();
    assert!(closed(&mut stream), "an oversized frame was read");
    // A body that is not a request.
    let mut stream = greeted();
    stream.write_all(&[0, 0, 0, 3, 0xFF, 0xFF, 0xFF]).unwrap();
    assert!(closed(&mut stream), "garbage was answered");
    // A second greeting.
    let mut stream = greeted();
    write_frame(&mut stream, &hello, MAX_REQUEST_LEN).unwrap();
    assert!(closed(&mut stream), "a second greeting was answered");

    // The signer is untouched: a proper client signs.
    let mut remote = connect_within(&socket, Duration::from_secs(1));
    remote
        .sign(slot(1, 0, VotePhase::Prepare), BlockId([1; 32]))
        .unwrap();
    drop(remote);
    serving.stop();
}

/// A raw stream to `socket`, retrying while a previous connection is still being released. Its
/// reads wait at most [`TIMEOUT`].
fn connect_raw(socket: &Path) -> UnixStream {
    let end = Instant::now() + Duration::from_secs(1);
    loop {
        let mut stream = UnixStream::connect(socket).unwrap();
        // A `Busy` answer comes at once; a free signer waits for the greeting. Peek without
        // blocking long: a byte here means `Busy`.
        stream
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                // Still open: the signer waits for a greeting, so this cannot meet `EINVAL`.
                stream.set_read_timeout(Some(TIMEOUT)).unwrap();
                return stream;
            }
            _ if Instant::now() < end => thread::sleep(Duration::from_millis(5)),
            other => panic!("the signer stayed busy: {other:?}"),
        }
    }
}

#[test]
fn an_unreachable_signer_is_found_again_and_resends() {
    let dir = TempDir::new("again");
    let serving = Serving::start(dir.path(), signer_with(dir.path(), 0..EPOCHS));
    let mut remote = client(&serving.socket);
    let at = slot(4, 1, VotePhase::Commit);
    let vote = remote.sign(at, BlockId([4; 32])).unwrap();

    // Stopped: every call is `Unavailable`, the vote and the read alike.
    let signer = serving.stop();
    assert!(matches!(
        remote.sign(slot(4, 2, VotePhase::Prepare), BlockId([4; 32])),
        Err(SignerError::Unavailable(_))
    ));
    assert!(matches!(
        remote.signed_at(4),
        Err(SignerError::Unavailable(_))
    ));

    // Restarted on the same log: the same client finds it again by itself, and the vote asked
    // again is the one stored, not a second signature.
    let serving = Serving::start(dir.path(), signer);
    assert_eq!(remote.sign(at, BlockId([4; 32])).unwrap(), vote);
    assert_eq!(remote.signed_at(4).unwrap(), vec![vote]);
    drop(remote);
    serving.stop();
}

#[test]
fn a_silent_signer_is_unavailable_within_the_timeout() {
    // A stand-in that greets and then never answers.
    let dir = TempDir::new("silent");
    let socket = dir.path().join("x.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let silent = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _: Request = read_frame(&mut stream, MAX_REQUEST_LEN).unwrap();
        write_frame(&mut stream, &Response::Hello { voter: voter() }, 1 << 20).unwrap();
        // Hold the connection open, unanswered, until the client gives up.
        let _ = read_frame::<Request>(&mut stream, MAX_REQUEST_LEN);
        thread::sleep(Duration::from_millis(500));
    });
    let timeout = Duration::from_millis(200);
    let mut remote = RemoteSigner::connect(&socket, NET, voter(), timeout).unwrap();
    let started = Instant::now();
    assert!(matches!(
        remote.sign(slot(1, 0, VotePhase::Prepare), BlockId([1; 32])),
        Err(SignerError::Unavailable(_))
    ));
    let waited = started.elapsed();
    assert!(
        waited >= timeout && waited < timeout * 5,
        "waited {waited:?} for a {timeout:?} timeout"
    );
    silent.join().unwrap();
}

#[test]
fn a_signer_answering_what_was_not_asked_is_corrupt() {
    // A stand-in that greets as the right validator and then answers each request with a fixed,
    // genuine vote: what was asked of it, or not. The client must take only what it asked for,
    // whatever the signer says; one that answers otherwise is broken, not absent, and the client
    // starts again on a new connection.
    let dir = TempDir::new("liar");
    let mut local = signer_with(dir.path(), 0..1);
    let asked = slot(1, 0, VotePhase::Prepare);
    let block = BlockId([1; 32]);
    let vote = local.sign(asked, block).unwrap();
    let stranger = hux_types::consensus::Vote {
        voter: ValidatorId([0xEE; 32]),
        ..vote.clone()
    };
    let answers = vec![
        Response::Vote(vote.clone()),        // 0: the vote asked for
        Response::Vote(stranger.clone()),    // 1: another validator's
        Response::Vote(vote.clone()),        // 2: asked for another block
        Response::Vote(vote.clone()),        // 3: asked for another round
        Response::Vote(vote.clone()),        // 4: asked for another phase
        Response::Vote(vote.clone()),        // 5: asked for another height
        Response::Votes(vec![vote.clone()]), // 6: height 1's votes, as asked
        Response::Votes(vec![vote.clone()]), // 7: asked for height 2's
        Response::Votes(vec![stranger]),     // 8: another validator's, at height 1
    ];
    let socket = dir.path().join("x.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let liar = thread::spawn(move || {
        let mut connections = 0;
        let mut answers = answers.into_iter();
        'serve: while let Ok((mut stream, _)) = listener.accept() {
            connections += 1;
            let _: Request = read_frame(&mut stream, MAX_REQUEST_LEN).unwrap();
            write_frame(&mut stream, &Response::Hello { voter: voter() }, 1 << 20).unwrap();
            while let Ok(_request) = read_frame::<Request>(&mut stream, MAX_REQUEST_LEN) {
                let answer = answers.next().expect("asked more than was scripted");
                write_frame(&mut stream, &answer, 1 << 20).unwrap();
                if answers.len() == 0 {
                    break 'serve;
                }
            }
        }
        connections
    });

    let mut remote = RemoteSigner::connect(&socket, NET, voter(), TIMEOUT).unwrap();
    let corrupt = |r: Result<_, SignerError>| matches!(r, Err(SignerError::Corrupt(_)));
    assert_eq!(remote.sign(asked, block).unwrap(), vote);
    assert!(
        corrupt(remote.sign(asked, block).map(|_| ())),
        "another validator's vote"
    );
    assert!(
        corrupt(remote.sign(asked, BlockId([2; 32])).map(|_| ())),
        "another block"
    );
    assert!(
        corrupt(
            remote
                .sign(slot(1, 1, VotePhase::Prepare), block)
                .map(|_| ())
        ),
        "round"
    );
    assert!(
        corrupt(
            remote
                .sign(slot(1, 0, VotePhase::Commit), block)
                .map(|_| ())
        ),
        "phase"
    );
    assert!(
        corrupt(
            remote
                .sign(slot(2, 0, VotePhase::Prepare), block)
                .map(|_| ())
        ),
        "height"
    );
    assert_eq!(remote.signed_at(1).unwrap(), vec![vote]);
    assert!(
        corrupt(remote.signed_at(2).map(|_| ())),
        "another height's votes"
    );
    assert!(
        corrupt(remote.signed_at(1).map(|_| ())),
        "another validator's votes"
    );
    drop(remote);
    // The first connection, then a new one after each of the seven corrupt answers but the
    // last (after which the client asked nothing more).
    assert_eq!(liar.join().unwrap(), 7);
}

#[test]
fn a_client_made_before_its_signer_finds_it_later() {
    // A node starts with a client that has not connected: its signer may not be up yet.
    let dir = TempDir::new("later");
    let mut remote = RemoteSigner::new(socket_path(&dir.path().join("s")), NET, voter(), TIMEOUT);
    let at = slot(1, 0, VotePhase::Prepare);
    assert!(matches!(
        remote.signed_at(1),
        Err(SignerError::Unavailable(_))
    ));
    assert!(matches!(
        remote.sign(at, BlockId([1; 32])),
        Err(SignerError::Unavailable(_))
    ));
    // Served: the same client connects on its next request, and signs.
    let serving = Serving::start(dir.path(), signer_with(dir.path(), 0..1));
    let vote = remote.sign(at, BlockId([1; 32])).unwrap();
    assert_eq!(remote.signed_at(1).unwrap(), vec![vote]);
    drop(remote);
    serving.stop();
}
