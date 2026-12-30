//! The node's HTTP routes (G7 · S8, plan D11, D19): a minimal HTTP/1.1 responder on tokio, on a
//! loopback address, with no HTTP crate in the trusted base.
//!
//! | Route | Answer |
//! |---|---|
//! | `GET /status` | the engine's status, one `key value` line each ([`status_text`]) |
//! | `POST /transactions` | the body is a transaction's canonical bytes: `200` and its id in hex when admitted, `422` and the refusal when not |
//! | `GET /metrics` | the node's OpenMetrics text (G6 · S9; G7 · S9 adds state growth) |
//!
//! Anything else is `404`, or `405` for a known route asked with the wrong method. Each
//! connection carries one request and is closed after the answer. A request is bounded before
//! it is read: its head at [`MAX_HEAD`] bytes, its body at [`MAX_BODY`] (a transaction's own
//! bound), and the whole exchange at [`REQUEST_TIMEOUT`], so a slow or oversized client costs a
//! task for a few seconds, never memory. Submitting grants nothing gossip does not: anyone may
//! publish a transaction to the network, and the mempool judges it the same way.

use std::{fmt::Write as _, time::Duration};

use hux_types::consensus::MAX_TRANSACTION_LEN;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use crate::{Status, node::Client};

/// The most bytes a request's head may hold: request line, headers, and the blank line that
/// ends them.
pub const MAX_HEAD: usize = 8 * 1024;
/// The most bytes a request's body may hold: one transaction.
pub const MAX_BODY: usize = MAX_TRANSACTION_LEN;
/// How long one connection may take, from accepting it to the end of the answer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A request, as far as the routes need it.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// An answer: a status code and a plain-text body.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub code: u16,
    pub body: String,
}

impl Answer {
    fn new(code: u16, body: impl Into<String>) -> Answer {
        Answer {
            code,
            body: body.into(),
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
        format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.code,
            self.body.len(),
            self.body
        )
        .into_bytes()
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

/// Answers one request.
async fn answer(request: Request, client: &Client) -> Answer {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/status") => Answer::new(200, status_text(&client.status())),
        ("POST", "/transactions") => match client.submit(request.body).await {
            Ok(Ok(id)) => Answer::new(200, format!("{}\n", hex::encode(id.0))),
            Ok(Err(refusal)) => Answer::new(422, format!("refused: {refusal}\n")),
            Err(fault) => Answer::new(503, format!("the node: {fault}\n")),
        },
        ("GET", "/metrics") => match client.metrics().await {
            Ok(report) => Answer::new(200, report.text),
            Err(fault) => Answer::new(503, format!("the node: {fault}\n")),
        },
        (_, "/status" | "/transactions" | "/metrics") => Answer::new(405, "wrong method\n"),
        _ => Answer::new(404, "no such route\n"),
    }
}

/// Reads one request from `stream`, answers it and closes.
async fn connection(mut stream: TcpStream, client: Client) {
    let exchange = async {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let reply = loop {
            match parse(&buffer) {
                Parsed::Complete(request) => break answer(request, &client).await,
                Parsed::Refused(refusal) => break refusal,
                Parsed::Partial => {}
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        };
        let _ = stream.write_all(&reply.bytes()).await;
        let _ = stream.shutdown().await;
    };
    // A client that stalls is dropped with its connection; it is owed no answer.
    let _ = tokio::time::timeout(REQUEST_TIMEOUT, exchange).await;
}

/// Serves the routes on `listener` until the task is dropped: each connection in a task of its
/// own.
pub async fn serve(listener: TcpListener, client: Client) {
    loop {
        if let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(connection(stream, client.clone()));
        }
    }
}

/// A blocking client for these routes, for the tools and tests beside a node (`hux-node load`,
/// the devnet tests): sends one request to `address` and returns the answer's code and body.
/// Waits at most [`REQUEST_TIMEOUT`] for each read and write.
pub fn request(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> std::io::Result<(u16, String)> {
    use std::io::{Read, Write};
    let invalid = |why: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, why.to_string());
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
    stream.take(MAX_ANSWER as u64).read_to_end(&mut reply)?;
    let text = String::from_utf8(reply).map_err(|_| invalid("an answer that is not UTF-8"))?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| invalid("an answer without a head"))?;
    let code = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| invalid("an answer without a status code"))?;
    Ok((code, body.to_string()))
}

/// The most bytes [`request`] reads of an answer: the metrics text is the longest.
pub const MAX_ANSWER: usize = 16 * 1024 * 1024;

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
}
