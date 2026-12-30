//! The node's HTTP routes (G7 · S8, plan D11, D19): a minimal HTTP/1.1 responder on tokio, on a
//! loopback address, with no HTTP crate in the trusted base.
//!
//! | Route | Answer |
//! |---|---|
//! | `GET /status` | the engine's status, one `key value` line each ([`status_text`]) |
//! | `POST /transactions` | the body is a transaction's canonical bytes: `200` and its id in hex when admitted, `422` and the refusal when not |
//! | `GET /metrics` | the node's OpenMetrics text (G6 · S9; G7 · S9 adds state growth) |
//! | `GET /snapshot` | a certified snapshot of the ledger at its tip, its canonical bytes ([`CertifiedSnapshot`]; G7 · S10, D21); `503` while the validator holds no certificate for its tip |
//!
//! A follower ([`crate::follower`]; G7 · S10) serves the same routes from its own ledger, but
//! holds no mempool and keeps no certificate: its `POST /transactions` and `GET /snapshot` are
//! `503`, saying so. Its status starts `role follower` where a validator's starts
//! `role validator`.
//!
//! Anything else is `404`, or `405` for a known route asked with the wrong method. Each
//! connection carries one request and is closed after the answer. A request is bounded before
//! it is read: its head at [`MAX_HEAD`] bytes, its body at [`MAX_BODY`] (a transaction's own
//! bound), and reading it at [`REQUEST_TIMEOUT`], so a slow or oversized client costs a task for
//! a few seconds, never memory. The answer is then computed and written within
//! [`ANSWER_TIMEOUT`], longer, since a snapshot may be large. Submitting grants nothing gossip
//! does not: anyone may publish a transaction to the network, and the mempool judges it the same
//! way. A snapshot grants nothing the block protocol does not: it is the state every block
//! committed so far leads to.

use std::{fmt::Write as _, time::Duration};

use hux_types::{codec::Codec, consensus::MAX_TRANSACTION_LEN};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use crate::{
    Status,
    follower::{FollowerClient, FollowerStatus},
    node::Client,
    snapshot::CertifiedSnapshot,
};

/// The most bytes a request's head may hold: request line, headers, and the blank line that
/// ends them.
pub const MAX_HEAD: usize = 8 * 1024;
/// The most bytes a request's body may hold: one transaction.
pub const MAX_BODY: usize = MAX_TRANSACTION_LEN;
/// How long reading one request may take, from accepting its connection.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long computing and writing one answer may take: a snapshot's bytes included.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);

/// A request, as far as the routes need it.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// The content type of a plain-text answer.
pub const TEXT: &str = "text/plain; charset=utf-8";
/// The content type of a binary answer: a snapshot's canonical bytes.
pub const BINARY: &str = "application/octet-stream";

/// An answer: a status code, a content type, and a body.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub code: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Answer {
    /// A plain-text answer.
    fn new(code: u16, body: impl Into<String>) -> Answer {
        Answer {
            code,
            content_type: TEXT,
            body: body.into().into_bytes(),
        }
    }

    /// A `200` answer of bytes.
    fn binary(body: Vec<u8>) -> Answer {
        Answer {
            code: 200,
            content_type: BINARY,
            body,
        }
    }

    /// The answer's bytes on the wire, the connection closed after it.
    pub fn bytes(&self) -> Vec<u8> {
        let reason = match self.code {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            413 => "Content Too Large",
            422 => "Unprocessable Content",
            _ => "Service Unavailable",
        };
        let mut bytes = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.code,
            self.content_type,
            self.body.len(),
        )
        .into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

/// How far a request has been read.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// More bytes are needed.
    Partial,
    /// A whole request.
    Complete(Request),
    /// No request: answer this and close.
    Refused(Answer),
}

/// Parses what has been read of a request so far. Pure, so its bounds and refusals are tested
/// without a socket.
///
/// **Its verdict is final:** once it answers `Complete` or `Refused` for some bytes, it gives the
/// same answer for those bytes followed by any others, so the connection loop may act on the
/// first verdict (the `parse_http` fuzz target holds it to this). That is why the head's end is
/// looked for only within the first [`MAX_HEAD`] bytes: a blank line found anywhere would let a
/// head refused as too long at `MAX_HEAD + 1` bytes become a complete one a byte later, when a
/// `\r\n\r\n` straddling the bound is finished. Bytes after a complete request's body are
/// ignored: one request per connection.
pub fn parse(buffer: &[u8]) -> Parsed {
    let window = &buffer[..buffer.len().min(MAX_HEAD)];
    let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buffer.len() >= MAX_HEAD {
            Parsed::Refused(Answer::new(413, "the request head is too long\n"))
        } else {
            Parsed::Partial
        };
    };
    let bad = |why: &str| Parsed::Refused(Answer::new(400, format!("{why}\n")));
    let Ok(head) = std::str::from_utf8(&buffer[..end]) else {
        return bad("the request head is not UTF-8");
    };
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(path), Some(version), None) = (
        request_line.next(),
        request_line.next(),
        request_line.next(),
        request_line.next(),
    ) else {
        return bad("the request line is not `METHOD PATH VERSION`");
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return bad("only HTTP/1.1 and HTTP/1.0 are spoken");
    }
    let mut length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return bad("a header without a colon");
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return bad("a body must have a Content-Length; no transfer encoding is spoken");
        }
        if name.eq_ignore_ascii_case("content-length") {
            // Two lengths would leave the body's end to whichever one a reader believes.
            if length.is_some() {
                return bad("Content-Length is given twice");
            }
            let Ok(parsed) = value.trim().parse::<usize>() else {
                return bad("Content-Length is not a number");
            };
            length = Some(parsed);
        }
    }
    let length = length.unwrap_or(0);
    if length > MAX_BODY {
        return Parsed::Refused(Answer::new(
            413,
            format!("a body holds at most {MAX_BODY} bytes\n"),
        ));
    }
    let start = end + 4;
    if buffer.len() < start + length {
        return Parsed::Partial;
    }
    Parsed::Complete(Request {
        method: method.to_string(),
        path: path.to_string(),
        body: buffer[start..start + length].to_vec(),
    })
}

/// The engine's status as `GET /status` gives it: one `key value` line each, in this order.
/// `round` is `none` between heights. What the launcher and the devnet tests read.
pub fn status_text(status: &Status) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "role validator");
    let round = status.round.map_or("none".to_string(), |r| r.to_string());
    let _ = writeln!(text, "height {}", status.tip.height);
    let _ = writeln!(text, "block {}", hex::encode(status.tip.id.0));
    let _ = writeln!(text, "state_root {}", hex::encode(status.state_root));
    let _ = writeln!(text, "round {round}");
    let _ = writeln!(text, "certified {}", status.certified);
    let _ = writeln!(text, "mempool {}", status.mempool);
    let _ = writeln!(text, "evidence {}", status.evidence);
    let _ = writeln!(text, "slashes {}", status.slashes);
    let _ = writeln!(text, "refused {}", status.refused);
    let _ = writeln!(text, "unsigned {}", status.unsigned);
    let _ = writeln!(text, "signer_unreachable {}", status.signer_unreachable);
    let _ = writeln!(text, "catching_up {}", status.catching_up);
    let _ = writeln!(text, "catch_ups {}", status.catch_ups);
    text
}

/// A follower's status as its `GET /status` gives it: one `key value` line each, in this
/// order, `height`, `block` and `state_root` as a validator's, so the launcher reads both alike.
pub fn follower_status_text(status: &FollowerStatus) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "role follower");
    let _ = writeln!(text, "height {}", status.tip.height);
    let _ = writeln!(text, "block {}", hex::encode(status.tip.id.0));
    let _ = writeln!(text, "state_root {}", hex::encode(status.state_root));
    let _ = writeln!(text, "validators_found {}", status.validators_found);
    let _ = writeln!(text, "catch_ups {}", status.catch_ups);
    let _ = writeln!(text, "catch_ups_applied {}", status.catch_ups_applied);
    let _ = writeln!(text, "applied {}", status.applied);
    text
}

/// What the routes serve: a running validator or a running follower.
#[derive(Clone)]
pub enum Service {
    Validator(Client),
    Follower(FollowerClient),
}

impl From<Client> for Service {
    fn from(client: Client) -> Self {
        Service::Validator(client)
    }
}

impl From<FollowerClient> for Service {
    fn from(client: FollowerClient) -> Self {
        Service::Follower(client)
    }
}

/// The routes, for the `405` of a known route asked with the wrong method.
const ROUTES: [&str; 4] = ["/status", "/transactions", "/metrics", "/snapshot"];

/// Answers one request.
async fn answer(request: Request, service: &Service) -> Answer {
    let route = (request.method.as_str(), request.path.as_str());
    match (route, service) {
        (("GET", "/status"), Service::Validator(client)) => {
            Answer::new(200, status_text(&client.status()))
        }
        (("GET", "/status"), Service::Follower(client)) => {
            Answer::new(200, follower_status_text(&client.status()))
        }
        (("POST", "/transactions"), Service::Validator(client)) => {
            match client.submit(request.body).await {
                Ok(Ok(id)) => Answer::new(200, format!("{}\n", hex::encode(id.0))),
                Ok(Err(refusal)) => Answer::new(422, format!("refused: {refusal}\n")),
                Err(fault) => Answer::new(503, format!("the node: {fault}\n")),
            }
        }
        (("POST", "/transactions"), Service::Follower(_)) => Answer::new(
            503,
            "a follower holds no mempool: submit transactions to a validator\n",
        ),
        (("GET", "/metrics"), Service::Validator(client)) => match client.metrics().await {
            Ok(report) => Answer::new(200, report.text),
            Err(fault) => Answer::new(503, format!("the node: {fault}\n")),
        },
        (("GET", "/metrics"), Service::Follower(client)) => match client.metrics().await {
            Some(report) => Answer::new(200, report.text),
            None => Answer::new(503, "the follower has stopped\n"),
        },
        (("GET", "/snapshot"), Service::Validator(client)) => match client.snapshot().await {
            Ok(Some(snapshot)) => Answer::binary(snapshot.encode()),
            Ok(None) => Answer::new(
                503,
                "no certificate for the tip yet: ask again after the next block\n",
            ),
            Err(fault) => Answer::new(503, format!("the node: {fault}\n")),
        },
        (("GET", "/snapshot"), Service::Follower(_)) => Answer::new(
            503,
            "a follower keeps no certificate: take a snapshot from a validator\n",
        ),
        ((_, path), _) if ROUTES.contains(&path) => Answer::new(405, "wrong method\n"),
        _ => Answer::new(404, "no such route\n"),
    }
}

/// Reads one request from `stream` within [`REQUEST_TIMEOUT`], answers it within
/// [`ANSWER_TIMEOUT`], and closes.
async fn connection(mut stream: TcpStream, service: Service) {
    let read = async {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match parse(&buffer) {
                Parsed::Complete(request) => return Some(Ok(request)),
                Parsed::Refused(refusal) => return Some(Err(refusal)),
                Parsed::Partial => {}
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        }
    };
    // A client that stalls, or leaves, is dropped with its connection; it is owed no answer.
    let Ok(Some(read)) = tokio::time::timeout(REQUEST_TIMEOUT, read).await else {
        return;
    };
    let reply = async {
        let reply = match read {
            Ok(request) => answer(request, &service).await,
            Err(refusal) => refusal,
        };
        let _ = stream.write_all(&reply.bytes()).await;
        let _ = stream.shutdown().await;
    };
    let _ = tokio::time::timeout(ANSWER_TIMEOUT, reply).await;
}

/// Serves the routes for a validator or a follower on `listener` until the task is dropped:
/// each connection in a task of its own.
pub async fn serve(listener: TcpListener, service: impl Into<Service>) {
    let service = service.into();
    loop {
        if let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(connection(stream, service.clone()));
        }
    }
}

/// A blocking client for these routes, for the tools and tests beside a node (`hux-node load`,
/// the devnet tests): sends one request to `address` and returns the answer's code and body,
/// which must be text. Reads at most [`MAX_ANSWER`] bytes, and waits at most
/// [`REQUEST_TIMEOUT`] for each read and write.
pub fn request(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> std::io::Result<(u16, String)> {
    let (code, body) = request_bytes(address, method, path, body, MAX_ANSWER)?;
    let body = String::from_utf8(body).map_err(|_| invalid("an answer that is not UTF-8"))?;
    Ok((code, body))
}

/// As [`request`], for an answer of bytes (`GET /snapshot`): reads at most `max` bytes of the
/// answer, head included, and refuses one longer rather than returning part of it.
pub fn request_bytes(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
    max: usize,
) -> std::io::Result<(u16, Vec<u8>)> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect_timeout(&address, REQUEST_TIMEOUT)?;
    stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    let mut reply = Vec::new();
    // One byte past the bound tells an answer that fits from one cut short.
    stream.take(max as u64 + 1).read_to_end(&mut reply)?;
    if reply.len() > max {
        return Err(invalid("an answer longer than the bound"));
    }
    let end = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| invalid("an answer without a head"))?;
    let head =
        std::str::from_utf8(&reply[..end]).map_err(|_| invalid("a head that is not UTF-8"))?;
    let code = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| invalid("an answer without a status code"))?;
    Ok((code, reply[end + 4..].to_vec()))
}

/// An answer this client cannot use.
fn invalid(why: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, why.to_string())
}

/// The most bytes [`request`] reads of an answer: the metrics text is the longest.
pub const MAX_ANSWER: usize = 16 * 1024 * 1024;
/// The most bytes a client reads of `GET /snapshot`'s answer: a certified snapshot and a head.
pub const MAX_SNAPSHOT_ANSWER: usize = crate::snapshot::MAX_CERTIFIED_SNAPSHOT_LEN + MAX_HEAD;

/// Asks the validator at `address` for a certified snapshot and decodes it, for the tools and
/// tests beside a node, as [`request`]. It is not yet verified: [`CertifiedSnapshot::restore`]
/// verifies it against the chain spec's validator set.
pub fn fetch_snapshot(address: std::net::SocketAddr) -> std::io::Result<CertifiedSnapshot> {
    let (code, body) = request_bytes(address, "GET", "/snapshot", &[], MAX_SNAPSHOT_ANSWER)?;
    if code != 200 {
        let why = String::from_utf8_lossy(&body);
        return Err(std::io::Error::other(format!("{code}: {}", why.trim())));
    }
    CertifiedSnapshot::decode(&body).map_err(|e| invalid(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete(bytes: &[u8]) -> Request {
        match parse(bytes) {
            Parsed::Complete(request) => request,
            other => panic!("{other:?}"),
        }
    }

    fn refused(bytes: &[u8]) -> u16 {
        match parse(bytes) {
            Parsed::Refused(answer) => answer.code,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_request_is_read_once_whole() {
        assert_eq!(
            complete(b"GET /status HTTP/1.1\r\nHost: x\r\n\r\n"),
            Request {
                method: "GET".into(),
                path: "/status".into(),
                body: Vec::new()
            }
        );
        let post = b"POST /transactions HTTP/1.1\r\ncontent-length: 3\r\n\r\nabc";
        assert_eq!(complete(post).body, b"abc");
        // Any prefix of a request is partial, and never refused.
        for cut in 0..post.len() {
            assert_eq!(parse(&post[..cut]), Parsed::Partial, "cut at {cut}");
        }
    }

    #[test]
    fn a_request_out_of_bounds_or_malformed_is_refused() {
        assert_eq!(refused(&vec![b'a'; MAX_HEAD]), 413, "a head without an end");
        assert_eq!(
            refused(b"POST / HTTP/1.1\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\nx"),
            400,
            "two lengths"
        );
        let huge = format!(
            "POST /transactions HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        assert_eq!(
            refused(huge.as_bytes()),
            413,
            "a body past the bound, refused unread"
        );
        assert_eq!(refused(b"GET /status\r\n\r\n"), 400);
        assert_eq!(refused(b"GET /status HTTP/2\r\n\r\n"), 400);
        assert_eq!(refused(b"GET /status HTTP/1.1\r\nno colon\r\n\r\n"), 400);
        assert_eq!(
            refused(b"POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n"),
            400
        );
        assert_eq!(
            refused(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            400,
            "chunked bodies are not spoken"
        );
    }

    /// The verdict at the head's bound: a head whose blank line ends at byte `MAX_HEAD` is read,
    /// one a byte longer is refused, and neither verdict changes as more bytes arrive, even when
    /// the blank line straddles the bound (the property `parse_http` fuzzes, here at the one
    /// place inputs of libFuzzer's usual sizes do not reach).
    #[test]
    fn the_verdict_at_the_head_bound_is_final() {
        let request = |head_len: usize| {
            let start = b"GET /status HTTP/1.1\r\nX: ";
            let mut bytes = start.to_vec();
            bytes.resize(head_len - 4, b'a');
            bytes.extend_from_slice(b"\r\n\r\n");
            bytes
        };
        for (head_len, read) in [
            (MAX_HEAD, true),
            (MAX_HEAD + 1, false),
            (MAX_HEAD + 2, false),
        ] {
            let bytes = request(head_len);
            // From just short of the bound: shorter prefixes are partial, as any request's are.
            assert_eq!(parse(&bytes[..MAX_HEAD - 16]), Parsed::Partial);
            let mut first = None;
            for end in MAX_HEAD - 16..=bytes.len() {
                let parsed = parse(&bytes[..end]);
                match (&first, parsed) {
                    (None, Parsed::Partial) => {}
                    (None, decided) => first = Some(decided),
                    (Some(first), later) => assert_eq!(&later, first, "{head_len}, at {end}"),
                }
            }
            assert_eq!(
                matches!(first, Some(Parsed::Complete(_))),
                read,
                "a head of {head_len} bytes: {first:?}"
            );
        }
    }

    #[test]
    fn an_answer_names_its_length_and_closes() {
        let bytes = Answer::new(422, "refused: x\n").bytes();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 422 Unprocessable Content\r\n"));
        assert!(text.contains("Content-Length: 11\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.ends_with("\r\n\r\nrefused: x\n"));
    }

    #[test]
    fn a_binary_answer_names_its_type_and_carries_its_bytes() {
        let body = vec![0, 159, 146, 150, 255];
        let bytes = Answer::binary(body.clone()).bytes();
        let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&bytes[..end]).unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(
            head.contains("Content-Type: application/octet-stream"),
            "{head}"
        );
        assert!(head.contains("Content-Length: 5"), "{head}");
        assert_eq!(&bytes[end + 4..], body.as_slice());
    }

    /// Serves `answer` once on a loopback port, whatever the request; returns the address.
    fn serve_once(answer: Vec<u8>) -> std::net::SocketAddr {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut head = [0u8; 1024];
            let _ = stream.read(&mut head);
            let _ = stream.write_all(&answer);
        });
        address
    }

    #[test]
    fn the_byte_client_reads_its_bound_and_never_part_of_more() {
        let answer = Answer::binary(vec![7; 100]).bytes();
        let fits = answer.len();
        let (code, body) =
            request_bytes(serve_once(answer.clone()), "GET", "/snapshot", &[], fits).unwrap();
        assert_eq!((code, body), (200, vec![7; 100]));
        let error = request_bytes(serve_once(answer), "GET", "/snapshot", &[], fits - 1)
            .expect_err("one byte over the bound");
        assert!(
            error.to_string().contains("longer than the bound"),
            "{error}"
        );
        let error = request(
            serve_once(Answer::binary(vec![0xFF]).bytes()),
            "GET",
            "/",
            &[],
        )
        .expect_err("not text");
        assert!(error.to_string().contains("not UTF-8"), "{error}");
    }

    #[test]
    fn a_status_says_its_role_first() {
        let follower = FollowerStatus {
            tip: hux_consensus::Tip {
                height: 9,
                id: hux_types::consensus::BlockId([1; 32]),
            },
            state_root: [2; 32],
            validators_found: 4,
            catch_ups: 3,
            catch_ups_applied: 2,
            applied: 9,
        };
        let text = follower_status_text(&follower);
        assert!(text.starts_with("role follower\nheight 9\n"), "{text}");
        assert!(text.contains("validators_found 4\n"), "{text}");
    }
}
