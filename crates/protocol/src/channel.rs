//! Server-to-executor channel message types.
//!
//! The transport (authenticated channel, issue #15) carries these
//! as JSON. The executor verifies token and proof itself; the
//! server is a courier, never an authority on scope.

use serde::{Deserialize, Serialize};

use crate::pop::ProofOfPossession;
use crate::stream::{StreamAck, StreamChunk, StreamFinal};
use crate::transfer::{
    DownloadRequest, TransferAbortReason, TransferAck, TransferChunk, TransferRequest,
    TransferTrailer,
};

/// Wire protocol version of the executor channel, separate
/// from the package version. Upgrades are lockstep-only
/// (#539): a peer announcing a different protocol version is
/// refused by name instead of failing as an opaque disconnect.
/// Version 0 is reserved for peers predating this field, which
/// parse through the serde default and are then refused with
/// the same named reason. Bump on any wire-incompatible frame
/// change.
pub const PROTOCOL_VERSION: u32 = 1;

/// One command forwarded from the server to an executor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRequest {
    /// Dual-signed capability token (JWS General JSON).
    pub token: String,
    /// Dual-signed proof of possession for this command.
    pub proof: ProofOfPossession,
    /// Command specification as presented by the client.
    pub command: serde_json::Value,
    /// Session Ed25519 public key, base64url. Bound by token `cnf`.
    pub session_ed25519_public_key: String,
    /// Session ML-DSA-65 public key, base64url. Bound by token `cnf`.
    pub session_ml_dsa_65_public_key: String,
}

/// Audit entry reported by an executor after execution. The
/// executor-local JSONL remains the ground truth; this report feeds
/// the server-side audit table and UI.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditReport {
    /// Token identifier.
    pub jti: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was approved.
    pub sudo: bool,
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Command as presented.
    pub command: String,
    /// Time, Unix seconds.
    pub at: i64,
    /// Why the executor rejected the command without running
    /// it; `None` when the command ran. Defaults to `None` so
    /// reports from executors predating this field still parse.
    #[serde(default)]
    pub rejection_reason: Option<String>,
}

/// One frame on the Noise channel, JSON inside the encrypted
/// transport. Frames are capped near 32 KiB on the wire to limit
/// head-of-line blocking; large payloads chunk.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChannelFrame {
    /// Executor greeting after handshake: identity and versions.
    Hello {
        /// Machine name this executor serves.
        machine: String,
        /// Unix user this instance executes as.
        user: String,
        /// Whether a root helper is configured for elevation.
        elevation_available: bool,
        /// Executor software (package) version.
        version: String,
        /// Executor wire protocol version; absent in peers
        /// predating #539, which default to 0 and are refused.
        #[serde(default)]
        protocol_version: u32,
    },
    /// Coordinator greeting: its clock for expiry sanity.
    Welcome {
        /// Coordinator time, Unix seconds.
        now: i64,
        /// Coordinator software (package) version; absent in
        /// peers predating #539.
        #[serde(default)]
        version: String,
        /// Coordinator wire protocol version; absent in peers
        /// predating #539, which default to 0 and are refused.
        #[serde(default)]
        protocol_version: u32,
    },
    /// Coordinator refusal of the channel before registration,
    /// naming the reason so the executor log states why instead
    /// of a bare disconnect (#539). Sent only for protocol
    /// version mismatch; allowlist refusal stays silent.
    Refused {
        /// Machine-readable refusal reason.
        reason: String,
        /// Protocol version the coordinator requires.
        expected_protocol_version: u32,
        /// Protocol version the executor announced.
        actual_protocol_version: u32,
    },
    /// Coordinator dispatches one command.
    Dispatch {
        /// Correlation identifier for this command.
        command_id: String,
        /// The forwarded command.
        request: Box<CommandRequest>,
    },
    /// Executor streams one output chunk for a running command.
    /// The chunk carries its stream and byte offset within that
    /// stream; `command_id` tags the command (#68).
    Stream {
        /// Correlation identifier from dispatch.
        command_id: String,
        /// The output chunk.
        chunk: StreamChunk,
    },
    /// Executor ends a command: exit status,
    /// timeout/cancellation state, and total bytes per stream.
    /// Sent after the command's chunks; streaming is the only
    /// output mode and there is no whole-output result frame
    /// (#68).
    StreamFinal {
        /// Correlation identifier from dispatch.
        command_id: String,
        /// How the command ended and how much it produced.
        stream_final: StreamFinal,
        /// Audit report for the server-side table.
        audit: AuditReport,
    },
    /// Coordinator cancels a running command (client disconnect
    /// or explicit cancel): the executor kills the process group
    /// and answers with a cancelled final frame. Highest-priority
    /// control frame (#68).
    Cancel {
        /// Correlation identifier from dispatch.
        command_id: String,
    },
    /// Coordinator acknowledges streamed bytes; after a channel
    /// drop the executor resumes the stream from the acknowledged
    /// offset (#68).
    StreamAck {
        /// Correlation identifier from dispatch.
        command_id: String,
        /// Acknowledged stream and next offset.
        ack: StreamAck,
    },
    /// Coordinator starts one upload: capability token,
    /// dual-signed manifest, and session public keys. The
    /// executor verifies all three before opening anything (#58).
    TransferStart {
        /// The forwarded transfer request.
        request: Box<TransferRequest>,
        /// Always zero for uploads, where the executor's
        /// retained temp file is the authoritative resume
        /// state; a nonzero value is refused. (Downloads
        /// carry their offset inside the proof-bound body,
        /// #549.)
        resume_offset: u64,
    },
    /// Coordinator starts one download (#549): capability
    /// token, dual-signed proof of possession over the
    /// `{transfer_id, path, offset}` body, and session public
    /// keys. The executor verifies all three, including proof
    /// freshness and nonce replay, before opening anything.
    DownloadStart {
        /// The forwarded download request.
        request: Box<DownloadRequest>,
    },
    /// One file-transfer chunk in either direction, tagged by
    /// transfer ID and byte offset inside the chunk (#58).
    TransferChunk {
        /// The file chunk.
        chunk: TransferChunk,
    },
    /// Receiver acknowledges durably received transfer bytes;
    /// after a channel drop the sender resumes from the
    /// acknowledged offset (#58).
    TransferAck {
        /// Acknowledged transfer and next offset.
        ack: TransferAck,
    },
    /// Sender ends a transfer with the actual size and
    /// whole-file SHA-384 trailer (#58).
    TransferComplete {
        /// The end-of-transfer trailer.
        trailer: TransferTrailer,
    },
    /// Either side aborts a transfer before completion; the
    /// receiver deletes its retained temp file (#58).
    TransferAbort {
        /// Transfer being aborted.
        transfer_id: String,
        /// Why the transfer ended early.
        reason: TransferAbortReason,
    },
    /// Coordinator acknowledges a stream final; executor may
    /// drop its in-memory buffer for this command.
    Ack {
        /// Correlation identifier being acknowledged.
        command_id: String,
    },
    /// Liveness probe either direction.
    Ping {
        /// Probe sequence number.
        sequence: u64,
    },
    /// Liveness reply.
    Pong {
        /// Sequence number from the ping.
        sequence: u64,
    },
}

#[cfg(test)]
mod frame_tests {
    use super::ChannelFrame;
    use crate::stream::{OutputStream, StreamAck, StreamChunk, StreamFinal};

    #[test]
    fn frames_round_trip_and_reject_unknown() {
        let frame = ChannelFrame::Hello {
            machine: "host-a".to_owned(),
            user: "alice".to_owned(),
            elevation_available: true,
            version: "0.1.0".to_owned(),
            protocol_version: super::PROTOCOL_VERSION,
        };
        let json = serde_json::to_string(&frame).unwrap();
        let back: ChannelFrame = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, ChannelFrame::Hello { .. }));
        assert!(serde_json::from_str::<ChannelFrame>(r#"{"type":"nope"}"#).is_err());

        // Streaming frames (#68) round-trip with their tags.
        let frames = [
            ChannelFrame::Stream {
                command_id: "c1".to_owned(),
                chunk: StreamChunk::new(OutputStream::Stdout, 7, b"hi"),
            },
            ChannelFrame::Cancel {
                command_id: "c1".to_owned(),
            },
            ChannelFrame::StreamAck {
                command_id: "c1".to_owned(),
                ack: StreamAck {
                    stream: OutputStream::Stderr,
                    next_offset: 3,
                },
            },
        ];
        for frame in frames {
            let back: ChannelFrame =
                serde_json::from_str(&serde_json::to_string(&frame).unwrap()).unwrap();
            assert_eq!(
                serde_json::to_string(&back).unwrap(),
                serde_json::to_string(&frame).unwrap()
            );
        }
        let final_json = serde_json::to_string(&ChannelFrame::StreamFinal {
            command_id: "c1".to_owned(),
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
            audit: super::AuditReport {
                jti: "j".to_owned(),
                machine: "host-a".to_owned(),
                user: "alice".to_owned(),
                sudo: false,
                purpose: "Test.".to_owned(),
                command: "true".to_owned(),
                at: 0,
                rejection_reason: None,
            },
        })
        .unwrap();
        assert!(
            final_json.contains(r#""type":"stream_final""#),
            "{final_json}"
        );
        assert!(serde_json::from_str::<ChannelFrame>(&final_json).is_ok());
    }

    #[test]
    fn pre_versioning_peers_parse_as_protocol_zero() {
        // A Hello/Welcome from before #539 has no protocol
        // version field; it must parse as 0 so the receiver can
        // refuse it by name instead of failing to parse.
        let hello: ChannelFrame = serde_json::from_str(
            r#"{"type":"hello","machine":"host-a","user":"alice","elevation_available":false,"version":"0.1.0"}"#,
        )
        .unwrap();
        assert!(matches!(
            hello,
            ChannelFrame::Hello {
                protocol_version: 0,
                ..
            }
        ));
        let welcome: ChannelFrame = serde_json::from_str(r#"{"type":"welcome","now":42}"#).unwrap();
        assert!(matches!(
            welcome,
            ChannelFrame::Welcome {
                protocol_version: 0,
                ..
            }
        ));
        let refused = ChannelFrame::Refused {
            reason: "protocol_version_mismatch".to_owned(),
            expected_protocol_version: super::PROTOCOL_VERSION,
            actual_protocol_version: 0,
        };
        let back: ChannelFrame =
            serde_json::from_str(&serde_json::to_string(&refused).unwrap()).unwrap();
        assert!(matches!(
            back,
            ChannelFrame::Refused {
                actual_protocol_version: 0,
                ..
            }
        ));
    }
}
