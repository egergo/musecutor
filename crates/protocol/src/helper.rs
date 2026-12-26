//! Root-helper Unix socket protocol.
//!
//! The unprivileged executor forwards elevated command requests
//! to the root helper, which re-verifies both signatures and
//! proof of possession itself, owns the nonce store and the
//! authoritative audit log, and executes as root. Messages are
//! newline-delimited JSON, one request per connection. An
//! execution (#68) answers zero or more chunk replies in
//! offset order per stream, then exactly one stream-final
//! reply; streaming is the only output mode. Closing the
//! connection before the final reply is the executor's
//! cancellation signal to the helper. The request tag stays
//! `execute_streaming`, so a helper that predates streaming
//! refuses it as unknown instead of answering in a shape the
//! consumer does not expect.

use serde::{Deserialize, Serialize};

use crate::channel::{AuditReport, CommandRequest};
use crate::stream::{StreamChunk, StreamFinal};

/// Request from executor to root helper.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperRequest {
    /// Execute one elevated command streaming its output:
    /// zero or more `stream_chunk` replies as output is
    /// produced, then exactly one `stream_final` reply.
    /// Closing the connection before the final reply cancels
    /// the command.
    ExecuteStreaming {
        /// The forwarded command, verified again by the helper.
        request: Box<CommandRequest>,
    },
    /// Liveness probe.
    Ping,
}

/// Reply from root helper to executor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperReply {
    /// One streamed output chunk of a running elevated
    /// command (#68); the same offset-tagged chunk the
    /// executor forwards on the channel, so no re-chunking
    /// or re-offsetting happens at the executor.
    StreamChunk {
        /// The output chunk.
        chunk: StreamChunk,
    },
    /// Streaming execution finished: sent after every chunk
    /// reply, with the totals the executor checks against
    /// the chunks it received.
    StreamFinal {
        /// How the command ended and how much it produced.
        stream_final: StreamFinal,
        /// Audit report, boxed so the reply enum stays small.
        audit: Box<AuditReport>,
    },
    /// Verification or policy rejection; nothing executed.
    Rejected {
        /// Coarse reason, no oracle detail.
        reason: String,
    },
    /// Liveness reply.
    Pong,
}

#[cfg(test)]
mod tests {
    use super::{HelperReply, HelperRequest};
    use crate::channel::AuditReport;
    use crate::stream::{OutputStream, StreamChunk, StreamFinal};

    #[test]
    fn round_trip_and_reject_unknown() {
        let json = serde_json::to_string(&HelperRequest::Ping).unwrap();
        assert!(matches!(
            serde_json::from_str::<HelperRequest>(&json).unwrap(),
            HelperRequest::Ping
        ));
        assert!(serde_json::from_str::<HelperRequest>(r#"{"type":"nope"}"#).is_err());
        // The streaming request is its own type tag, so a
        // helper that does not know it refuses rather than
        // answering in another shape.
        let streaming = serde_json::from_str::<HelperRequest>(
            r#"{"type":"execute_streaming","request":{"token":"t","session_ed25519_public_key":"AA","session_ml_dsa_65_public_key":"AA","proof":{"payload":{"jti":"j","method":"POST","path":"/v1/commands","body_sha384":"AA","iat":0,"nonce":"AA","purpose":"p","elevate":true},"ed25519_signature":"AA","ml_dsa_65_signature":"AA"},"command":{"argv":["true"]}}}"#,
        )
        .unwrap();
        assert!(matches!(streaming, HelperRequest::ExecuteStreaming { .. }));
        assert!(
            serde_json::to_string(&streaming)
                .unwrap()
                .contains(r#""type":"execute_streaming""#)
        );
        let json = serde_json::to_string(&HelperReply::Pong).unwrap();
        assert!(matches!(
            serde_json::from_str::<HelperReply>(&json).unwrap(),
            HelperReply::Pong
        ));
    }

    #[test]
    fn streaming_replies_round_trip_and_reject_unknown_fields() {
        let chunk = HelperReply::StreamChunk {
            chunk: StreamChunk::new(OutputStream::Stderr, 7, b"hi"),
        };
        let json = serde_json::to_string(&chunk).unwrap();
        assert!(json.contains(r#""type":"stream_chunk""#), "{json}");
        assert!(matches!(
            serde_json::from_str::<HelperReply>(&json).unwrap(),
            HelperReply::StreamChunk { .. }
        ));
        assert!(
            serde_json::from_str::<HelperReply>(
                r#"{"type":"stream_chunk","chunk":{"stream":"stdout","offset":0,"data":"aGk"},"extra":1}"#
            )
            .is_err()
        );

        let final_reply = HelperReply::StreamFinal {
            stream_final: StreamFinal {
                exit_code: Some(0),
                timed_out: false,
                cancelled: false,
                signal: None,
                stdout_bytes: 2,
                stderr_bytes: 0,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            audit: Box::new(AuditReport {
                jti: "j".to_owned(),
                machine: "host-a".to_owned(),
                user: "alice".to_owned(),
                sudo: true,
                purpose: "Test.".to_owned(),
                command: "true".to_owned(),
                at: 0,
                rejection_reason: None,
            }),
        };
        let json = serde_json::to_string(&final_reply).unwrap();
        assert!(json.contains(r#""type":"stream_final""#), "{json}");
        assert!(matches!(
            serde_json::from_str::<HelperReply>(&json).unwrap(),
            HelperReply::StreamFinal { .. }
        ));
    }
}
