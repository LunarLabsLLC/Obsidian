use std::io::Cursor;
use std::sync::OnceLock;

use obsidian_ssh::agent::{
    AGENT_FRAME_HEADER_LEN, AgentError, AgentHandler, AgentIdentity, AgentIoError, AgentRequest,
    AgentResponse, MAX_AGENT_FRAME_LEN, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE, SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, SignRequest,
    decode_frame_len, dispatch_frame, dispatch_payload, frame_payload, read_frame_payload,
    serve_one, unframe,
};
use obsidian_ssh::{
    NewKey, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512, SignFlags, SshError, SshKey,
};

fn rsa_3072() -> &'static SshKey {
    static KEY: OnceLock<SshKey> = OnceLock::new();
    KEY.get_or_init(|| SshKey::generate(NewKey::Rsa3072, "rsa-agent").unwrap())
}

struct TestHandler<'a> {
    keys: Vec<&'a SshKey>,
    approve: bool,
    identity_calls: usize,
    sign_calls: usize,
}

impl<'a> TestHandler<'a> {
    fn new(keys: Vec<&'a SshKey>, approve: bool) -> Self {
        Self {
            keys,
            approve,
            identity_calls: 0,
            sign_calls: 0,
        }
    }
}

impl AgentHandler for TestHandler<'_> {
    fn identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
        self.identity_calls += 1;
        self.keys
            .iter()
            .map(|key| AgentIdentity::from_key(key))
            .collect()
    }

    fn sign(&mut self, request: &SignRequest) -> Result<Vec<u8>, SshError> {
        self.sign_calls += 1;
        let key = self
            .keys
            .iter()
            .copied()
            .find(|candidate| {
                candidate
                    .public_key_blob()
                    .map(|blob| blob == request.key_blob)
                    .unwrap_or(false)
            })
            .ok_or(SshError::PublicKeyMismatch)?;
        key.check_sign_request(&request.key_blob, request.flags.bits())?;
        if !self.approve {
            return Err(SshError::Denied);
        }
        key.sign(&request.key_blob, &request.data, request.flags.bits())
    }
}

fn raw_sign_request_frame(key_blob: &[u8], data: &[u8], raw_flags: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(SSH_AGENTC_SIGN_REQUEST);
    payload.extend_from_slice(&(key_blob.len() as u32).to_be_bytes());
    payload.extend_from_slice(key_blob);
    payload.extend_from_slice(&(data.len() as u32).to_be_bytes());
    payload.extend_from_slice(data);
    payload.extend_from_slice(&raw_flags.to_be_bytes());
    let mut frame = Vec::with_capacity(AGENT_FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

#[test]
fn request_and_response_frames_round_trip() {
    let ed = SshKey::generate(NewKey::Ed25519, "ed-comment").unwrap();
    let rsa = rsa_3072();

    let list_req = AgentRequest::RequestIdentities;
    let list_frame = list_req.encode_frame().unwrap();
    assert_eq!(list_frame, vec![0, 0, 0, 1, SSH_AGENTC_REQUEST_IDENTITIES]);
    assert_eq!(AgentRequest::decode_frame(&list_frame), Ok(list_req));

    let sign_req = AgentRequest::Sign(SignRequest {
        key_blob: rsa.public_key_blob().unwrap(),
        data: b"sign this payload".to_vec(),
        flags: SignFlags::RsaSha512,
    });
    let sign_frame = sign_req.encode_frame().unwrap();
    assert_eq!(AgentRequest::decode_frame(&sign_frame), Ok(sign_req));

    let failure = AgentResponse::Failure;
    let failure_frame = failure.encode_frame().unwrap();
    assert_eq!(failure_frame, vec![0, 0, 0, 1, SSH_AGENT_FAILURE]);
    assert_eq!(AgentResponse::decode_frame(&failure_frame), Ok(failure));

    let ids = AgentResponse::Identities(vec![
        AgentIdentity::from_key(&ed).unwrap(),
        AgentIdentity::from_key(rsa).unwrap(),
    ]);
    let ids_frame = ids.encode_frame().unwrap();
    assert_eq!(ids_frame[4], SSH_AGENT_IDENTITIES_ANSWER);
    assert_eq!(AgentResponse::decode_frame(&ids_frame), Ok(ids));

    let sig_resp = AgentResponse::SignResponse(vec![1, 2, 3, 4]);
    let sig_frame = sig_resp.encode_frame().unwrap();
    assert_eq!(sig_frame[4], SSH_AGENT_SIGN_RESPONSE);
    assert_eq!(AgentResponse::decode_frame(&sig_frame), Ok(sig_resp));
}

#[test]
fn frame_size_limit_is_enforced_at_256_kib() {
    assert_eq!(MAX_AGENT_FRAME_LEN, 262_144);
    assert_eq!(decode_frame_len([0, 0, 0, 0]), Err(AgentError::EmptyFrame));
    assert_eq!(decode_frame_len([0, 0, 0, 1]), Ok(1));
    assert_eq!(
        decode_frame_len((MAX_AGENT_FRAME_LEN as u32).to_be_bytes()),
        Ok(MAX_AGENT_FRAME_LEN)
    );
    assert_eq!(
        decode_frame_len(((MAX_AGENT_FRAME_LEN + 1) as u32).to_be_bytes()),
        Err(AgentError::FrameTooLarge)
    );
    assert_eq!(
        decode_frame_len(u32::MAX.to_be_bytes()),
        Err(AgentError::FrameTooLarge)
    );

    let ed = SshKey::generate(NewKey::Ed25519, "cap").unwrap();
    let key_blob = ed.public_key_blob().unwrap();
    let overhead = 1 + 4 + key_blob.len() + 4 + 4;
    let max_data = vec![0xab; MAX_AGENT_FRAME_LEN - overhead];
    let at_limit = AgentRequest::Sign(SignRequest {
        key_blob: key_blob.clone(),
        data: max_data,
        flags: SignFlags::Default,
    });
    let encoded = at_limit.encode_frame().unwrap();
    assert_eq!(encoded.len(), AGENT_FRAME_HEADER_LEN + MAX_AGENT_FRAME_LEN);
    assert_eq!(AgentRequest::decode_frame(&encoded), Ok(at_limit));

    let mut handler = TestHandler::new(vec![&ed], true);
    let response_frame = dispatch_frame(&mut handler, &encoded).unwrap();
    assert!(matches!(
        AgentResponse::decode_frame(&response_frame),
        Ok(AgentResponse::SignResponse(_))
    ));
    assert_eq!(handler.sign_calls, 1);

    let above_limit = AgentRequest::Sign(SignRequest {
        key_blob: key_blob.clone(),
        data: vec![0xab; MAX_AGENT_FRAME_LEN - overhead + 1],
        flags: SignFlags::Default,
    });
    assert_eq!(above_limit.encode_frame(), Err(AgentError::FrameTooLarge));

    let raw_oversized = raw_sign_request_frame(&key_blob, &vec![0xab; MAX_AGENT_FRAME_LEN], 0);
    assert_eq!(
        AgentRequest::decode_frame(&raw_oversized),
        Err(AgentError::FrameTooLarge)
    );
    let mut spy = TestHandler::new(vec![&ed], true);
    assert_eq!(
        dispatch_frame(&mut spy, &raw_oversized),
        Err(AgentError::FrameTooLarge)
    );
    assert_eq!(spy.sign_calls, 0);
    assert_eq!(spy.identity_calls, 0);

    let oversized_response = AgentResponse::SignResponse(vec![0u8; MAX_AGENT_FRAME_LEN]);
    assert_eq!(
        oversized_response.encode_frame(),
        Err(AgentError::FrameTooLarge)
    );
}

#[test]
fn truncated_empty_and_malformed_frames_are_rejected_before_handler() {
    let ed = SshKey::generate(NewKey::Ed25519, "malformed").unwrap();
    let mut handler = TestHandler::new(vec![&ed], true);

    for truncated in [
        [].as_slice(),
        &[0],
        &[0, 0, 0],
        &[0, 0, 0, 1],
        &[0, 0, 0, 5, SSH_AGENTC_SIGN_REQUEST, 0, 0],
    ] {
        assert_eq!(unframe(truncated), Err(AgentError::Truncated));
        assert_eq!(
            dispatch_frame(&mut handler, truncated),
            Err(AgentError::Truncated)
        );
    }

    assert_eq!(unframe(&[0, 0, 0, 0]), Err(AgentError::EmptyFrame));
    assert_eq!(
        dispatch_frame(&mut handler, &[0, 0, 0, 0]),
        Err(AgentError::EmptyFrame)
    );
    assert_eq!(
        AgentRequest::decode_payload(&[]),
        Err(AgentError::EmptyFrame)
    );
    assert_eq!(frame_payload(&[]), Err(AgentError::EmptyFrame));

    let trailing_frame = [0, 0, 0, 1, SSH_AGENTC_REQUEST_IDENTITIES, 0xff];
    assert_eq!(unframe(&trailing_frame), Err(AgentError::Malformed));
    assert_eq!(
        dispatch_frame(&mut handler, &trailing_frame),
        Err(AgentError::Malformed)
    );

    let list_with_extra = frame_payload(&[SSH_AGENTC_REQUEST_IDENTITIES, 0x00]).unwrap();
    assert_eq!(
        dispatch_frame(&mut handler, &list_with_extra),
        Err(AgentError::Malformed)
    );

    let truncated_sign_payload =
        frame_payload(&[SSH_AGENTC_SIGN_REQUEST, 0, 0, 0, 8, 1, 2]).unwrap();
    assert_eq!(
        dispatch_frame(&mut handler, &truncated_sign_payload),
        Err(AgentError::Malformed)
    );

    let mut sign_with_trailing = raw_sign_request_frame(&[1, 2], &[3], 0);
    sign_with_trailing.push(0x99);
    let new_len = (sign_with_trailing.len() - AGENT_FRAME_HEADER_LEN) as u32;
    sign_with_trailing[..AGENT_FRAME_HEADER_LEN].copy_from_slice(&new_len.to_be_bytes());
    assert_eq!(
        dispatch_frame(&mut handler, &sign_with_trailing),
        Err(AgentError::Malformed)
    );

    assert_eq!(handler.identity_calls, 0);
    assert_eq!(handler.sign_calls, 0);

    let huge_count = frame_payload(&[SSH_AGENT_IDENTITIES_ANSWER, 0xff, 0xff, 0xff, 0xff]).unwrap();
    assert_eq!(
        AgentResponse::decode_frame(&huge_count),
        Err(AgentError::Malformed)
    );

    let bad_utf8_comment = frame_payload(&[
        SSH_AGENT_IDENTITIES_ANSWER,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        1,
        0x41,
        0,
        0,
        0,
        2,
        0xff,
        0xfe,
    ])
    .unwrap();
    assert_eq!(
        AgentResponse::decode_frame(&bad_utf8_comment),
        Err(AgentError::Malformed)
    );
}

#[test]
fn unsupported_opcodes_and_flags_return_failure_without_invoking_handler() {
    let ed = SshKey::generate(NewKey::Ed25519, "opcodes").unwrap();
    let mut handler = TestHandler::new(vec![&ed], true);

    for (opcode, extra) in [
        (17u8, b"add-identity-body".as_slice()),
        (18u8, b"remove-identity".as_slice()),
        (22u8, b"lock-passphrase".as_slice()),
        (27u8, b"\0\0\0\x05query".as_slice()),
        (255u8, b"".as_slice()),
    ] {
        let mut payload = vec![opcode];
        payload.extend_from_slice(extra);
        let frame = frame_payload(&payload).unwrap();
        assert_eq!(
            AgentRequest::decode_frame(&frame),
            Err(AgentError::UnsupportedOpcode(opcode))
        );
        let response = dispatch_frame(&mut handler, &frame).unwrap();
        assert_eq!(
            AgentResponse::decode_frame(&response),
            Ok(AgentResponse::Failure)
        );
    }

    let blob = ed.public_key_blob().unwrap();
    for raw_flags in [
        0x01,
        SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512,
        0x08,
        u32::MAX,
    ] {
        let frame = raw_sign_request_frame(&blob, b"payload", raw_flags);
        assert_eq!(
            AgentRequest::decode_frame(&frame),
            Err(AgentError::UnsupportedFlags(raw_flags))
        );
        let response = dispatch_frame(&mut handler, &frame).unwrap();
        assert_eq!(
            AgentResponse::decode_frame(&response),
            Ok(AgentResponse::Failure)
        );
    }

    assert_eq!(handler.identity_calls, 0);
    assert_eq!(handler.sign_calls, 0);
}

#[test]
fn dispatcher_handles_identities_signing_denial_and_refusals() {
    let ed = SshKey::generate(NewKey::Ed25519, "ed-key").unwrap();
    let rsa = rsa_3072();
    let ed_blob = ed.public_key_blob().unwrap();
    let rsa_blob = rsa.public_key_blob().unwrap();

    let mut approved = TestHandler::new(vec![&ed, rsa], true);

    let list_response = dispatch_payload(&mut approved, &[SSH_AGENTC_REQUEST_IDENTITIES]).unwrap();
    assert_eq!(
        list_response,
        AgentResponse::Identities(vec![
            AgentIdentity {
                key_blob: ed_blob.clone(),
                comment: "ed-key".to_owned(),
            },
            AgentIdentity {
                key_blob: rsa_blob.clone(),
                comment: "rsa-agent".to_owned(),
            },
        ])
    );

    let ed_req = AgentRequest::Sign(SignRequest {
        key_blob: ed_blob.clone(),
        data: b"ed-data".to_vec(),
        flags: SignFlags::Default,
    })
    .encode_frame()
    .unwrap();
    let ed_resp =
        AgentResponse::decode_frame(&dispatch_frame(&mut approved, &ed_req).unwrap()).unwrap();
    assert_eq!(
        ed_resp,
        AgentResponse::SignResponse(ed.sign(&ed_blob, b"ed-data", 0).unwrap())
    );

    for (flags, bits) in [
        (SignFlags::RsaSha256, SSH_AGENT_RSA_SHA2_256),
        (SignFlags::RsaSha512, SSH_AGENT_RSA_SHA2_512),
    ] {
        let rsa_req = AgentRequest::Sign(SignRequest {
            key_blob: rsa_blob.clone(),
            data: b"rsa-data".to_vec(),
            flags,
        })
        .encode_frame()
        .unwrap();
        let rsa_resp =
            AgentResponse::decode_frame(&dispatch_frame(&mut approved, &rsa_req).unwrap()).unwrap();
        assert_eq!(
            rsa_resp,
            AgentResponse::SignResponse(rsa.sign(&rsa_blob, b"rsa-data", bits).unwrap())
        );
    }

    let rsa_sha1 = AgentRequest::Sign(SignRequest {
        key_blob: rsa_blob.clone(),
        data: b"rsa-sha1".to_vec(),
        flags: SignFlags::Default,
    })
    .encode_frame()
    .unwrap();
    assert_eq!(
        AgentResponse::decode_frame(&dispatch_frame(&mut approved, &rsa_sha1).unwrap()),
        Ok(AgentResponse::Failure)
    );

    let ed_with_rsa_flag = AgentRequest::Sign(SignRequest {
        key_blob: ed_blob.clone(),
        data: b"ed-bad-flag".to_vec(),
        flags: SignFlags::RsaSha256,
    })
    .encode_frame()
    .unwrap();
    assert_eq!(
        AgentResponse::decode_frame(&dispatch_frame(&mut approved, &ed_with_rsa_flag).unwrap()),
        Ok(AgentResponse::Failure)
    );

    let unknown_key = AgentRequest::Sign(SignRequest {
        key_blob: b"unknown-blob".to_vec(),
        data: b"msg".to_vec(),
        flags: SignFlags::Default,
    })
    .encode_frame()
    .unwrap();
    assert_eq!(
        AgentResponse::decode_frame(&dispatch_frame(&mut approved, &unknown_key).unwrap()),
        Ok(AgentResponse::Failure)
    );

    let mut denied = TestHandler::new(vec![&ed, rsa], false);
    assert_eq!(
        AgentResponse::decode_frame(&dispatch_frame(&mut denied, &ed_req).unwrap()),
        Ok(AgentResponse::Failure)
    );
    assert_eq!(denied.sign_calls, 1);
}

#[test]
fn stream_framing_serves_multiple_messages_and_handles_eof_and_truncation() {
    let ed = SshKey::generate(NewKey::Ed25519, "stream").unwrap();
    let blob = ed.public_key_blob().unwrap();
    let mut handler = TestHandler::new(vec![&ed], true);

    let mut input = Vec::new();
    input.extend_from_slice(&AgentRequest::RequestIdentities.encode_frame().unwrap());
    input.extend_from_slice(
        &AgentRequest::Sign(SignRequest {
            key_blob: blob.clone(),
            data: b"stream-data".to_vec(),
            flags: SignFlags::Default,
        })
        .encode_frame()
        .unwrap(),
    );

    let mut reader = Cursor::new(input);
    let mut output = Vec::new();
    assert!(serve_one(&mut reader, &mut output, &mut handler).unwrap());
    assert!(serve_one(&mut reader, &mut output, &mut handler).unwrap());
    assert!(!serve_one(&mut reader, &mut output, &mut handler).unwrap());

    let mut out_reader = Cursor::new(output);
    let first_payload = read_frame_payload(&mut out_reader).unwrap().unwrap();
    assert_eq!(
        AgentResponse::decode_payload(&first_payload).unwrap(),
        AgentResponse::Identities(vec![AgentIdentity::from_key(&ed).unwrap()])
    );
    let second_payload = read_frame_payload(&mut out_reader).unwrap().unwrap();
    assert_eq!(
        AgentResponse::decode_payload(&second_payload).unwrap(),
        AgentResponse::SignResponse(ed.sign(&blob, b"stream-data", 0).unwrap())
    );
    assert!(read_frame_payload(&mut out_reader).unwrap().is_none());

    let mut partial_header = Cursor::new(vec![0u8, 0, 0]);
    let mut sink = Vec::new();
    let err = serve_one(&mut partial_header, &mut sink, &mut handler).unwrap_err();
    assert!(matches!(err, AgentIoError::Protocol(AgentError::Truncated)));

    let mut partial_body = Cursor::new(vec![0u8, 0, 0, 5, SSH_AGENTC_SIGN_REQUEST, 1]);
    let err = serve_one(&mut partial_body, &mut sink, &mut handler).unwrap_err();
    assert!(matches!(err, AgentIoError::Protocol(AgentError::Truncated)));

    let mut oversized_header = Cursor::new(((MAX_AGENT_FRAME_LEN + 1) as u32).to_be_bytes());
    let err = serve_one(&mut oversized_header, &mut sink, &mut handler).unwrap_err();
    assert!(matches!(
        err,
        AgentIoError::Protocol(AgentError::FrameTooLarge)
    ));
}
