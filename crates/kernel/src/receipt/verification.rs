//! Signed verification records.
//!
//! A run receipt says what an agent did in one turn. A verification record
//! says what an *independent* check of the result found: which done-contract
//! checks passed, failed or could not be verified, on what evidence, by which
//! verifier, for which plan. It is signed with the same installation key as
//! run receipts but under its own format and signing domain, so neither can
//! be passed off as the other, and it names the orchestrating agent's receipt
//! chain head, so it is tied to the run it judges.
//!
//! Linux analogue: an IMA measurement entry next to the audit log — a signed
//! statement about state, kept apart from the record of actions.

use ring::signature;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    canonical_json, key_id_for, lower_hex_decode, receipt_hash, signing_message, ReceiptError,
    ReceiptSigner, TrustedReceiptKey, MAX_RECEIPT_BYTES, RECEIPT_SIGNATURE_ALGORITHM,
};
use crate::storage::hex_encode;
use crate::AgentId;

/// Version of the [`VerificationRecord`] schema this build writes and
/// verifies.
pub const VERIFICATION_RECORD_SCHEMA_VERSION: u32 = 1;
/// Envelope format identifier of a verification record.
pub const VERIFICATION_RECORD_FORMAT: &str = "starlings-verification-record-v1";
/// Domain-separation prefix of the signed message. Distinct from
/// [`RECEIPT_SIGNING_DOMAIN`](super::RECEIPT_SIGNING_DOMAIN).
pub const VERIFICATION_RECORD_SIGNING_DOMAIN: &[u8] = b"Starlings verification record v1\0";

/// One piece of evidence behind a check's verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationEvidence {
    /// `tool_call` (a call in the verifier's own turn), `file` (a path the
    /// check read) or `command` (a command the check ran).
    pub kind: String,
    /// The tool call id, the path, or the command line.
    pub reference: String,
    /// `sha256:<hex>` of what was observed (the tool result or the file
    /// content), when there is one.
    pub digest: Option<String>,
}

/// The verdict on one done-contract check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationCheck {
    /// The check's id in the done-contract.
    pub id: String,
    /// The check kind (`file_exists`, `state_assertion`, …).
    pub kind: String,
    /// `passed`, `failed` or `not_verified`.
    pub status: String,
    /// Whether the check is for a person to judge. A manual check is never
    /// `passed` in a record.
    pub manual: bool,
    /// What was observed, or why the check could not be verified.
    pub reason: String,
    /// The evidence.
    pub evidence: Vec<VerificationEvidence>,
}

/// What an independent verification of one run found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRecord {
    /// Schema version.
    pub schema_version: u32,
    /// Unique id of this record.
    pub record_id: String,
    /// The orchestrating agent whose run was verified.
    pub agent_id: String,
    /// The conversation (session) of the run.
    pub conversation: String,
    /// The plan that was carried out.
    pub plan_version: u64,
    /// Its approval digest.
    pub plan_digest: String,
    /// Digest of the done-contract that was checked.
    pub done_digest: String,
    /// `verified`, `failed` or `partially_verified`.
    pub verdict: String,
    /// Repair rounds that preceded this verification.
    pub repair_rounds: u32,
    /// One entry per check, in the contract's order.
    pub checks: Vec<VerificationCheck>,
    /// The verifier agent, when one ran.
    pub verifier_agent_id: Option<String>,
    /// The provider the verifier ran on.
    pub verifier_provider_id: Option<String>,
    /// The model the verifier ran on.
    pub verifier_model_id: Option<String>,
    /// Receipt ids of the verifier's turns.
    pub verifier_receipt_ids: Vec<String>,
    /// Files the run changed, as far as the kernel or the workers reported.
    pub files_changed: Vec<String>,
    /// Id of the orchestrating agent's latest run receipt when the record was
    /// signed. Set by the kernel.
    pub run_receipt_id: Option<String>,
    /// Hash of that receipt's signed envelope: the link into the run's
    /// receipt chain. Set by the kernel.
    pub run_receipt_hash: Option<String>,
    /// When the record was signed (RFC 3339). Set by the kernel.
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordEnvelope {
    format: String,
    algorithm: String,
    key_id: String,
    public_key_hex: String,
    record: Value,
    signature_hex: String,
}

/// A verification record as signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedVerificationRecord {
    /// The body that was signed.
    pub record: VerificationRecord,
    /// Canonical envelope bytes.
    pub bytes: Vec<u8>,
    /// `sha256:<hex>` of `bytes`.
    pub record_hash: String,
}

/// A verification record whose signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVerificationRecord {
    /// The record.
    pub record: VerificationRecord,
    /// Id of the key that signed it.
    pub key_id: String,
    /// `sha256:<hex>` of the canonical signed envelope.
    pub record_hash: String,
}

fn check_consistency(record: &VerificationRecord) -> Result<(), ReceiptError> {
    let malformed = |message: String| Err(ReceiptError::Malformed(message));
    if !matches!(
        record.verdict.as_str(),
        "verified" | "failed" | "partially_verified"
    ) {
        return malformed(format!("unknown verdict {:?}", record.verdict));
    }
    let mut failed = false;
    let mut all_passed = true;
    let mut any_passed = false;
    for check in &record.checks {
        match check.status.as_str() {
            "passed" if check.manual => {
                return malformed(format!("manual check {:?} is recorded as passed", check.id))
            }
            "passed" => any_passed = true,
            "failed" => failed = true,
            "not_verified" => {}
            other => return malformed(format!("unknown check status {other:?}")),
        }
        if !check.manual && check.status != "passed" {
            all_passed = false;
        }
    }
    let expected = if failed {
        "failed"
    } else if all_passed && any_passed {
        "verified"
    } else {
        "partially_verified"
    };
    if record.verdict != expected {
        return malformed(format!(
            "verdict {:?} does not follow from the checks (expected {expected:?})",
            record.verdict
        ));
    }
    Ok(())
}

impl ReceiptSigner {
    /// Sign a verification record under
    /// [`VERIFICATION_RECORD_SIGNING_DOMAIN`]. A record whose verdict does
    /// not follow from its checks, or that records a manual check as passed,
    /// is refused.
    pub fn sign_verification_record(
        &self,
        record: &VerificationRecord,
    ) -> Result<SignedVerificationRecord, ReceiptError> {
        check_consistency(record)?;
        let body = serde_json::to_value(record)
            .map_err(|error| ReceiptError::Malformed(error.to_string()))?;
        let canonical_body = canonical_json(&body)?;
        let message = signing_message(
            VERIFICATION_RECORD_SIGNING_DOMAIN,
            self.key_id(),
            &canonical_body,
        );
        let public_key = self.public_key();
        let envelope = RecordEnvelope {
            format: VERIFICATION_RECORD_FORMAT.into(),
            algorithm: RECEIPT_SIGNATURE_ALGORITHM.into(),
            key_id: self.key_id().to_string(),
            public_key_hex: hex_encode(public_key.public_key()),
            record: body,
            signature_hex: hex_encode(self.sign_message(&message).as_ref()),
        };
        let bytes = canonical_json(
            &serde_json::to_value(&envelope)
                .map_err(|error| ReceiptError::Malformed(error.to_string()))?,
        )?;
        Ok(SignedVerificationRecord {
            record: record.clone(),
            record_hash: receipt_hash(&bytes),
            bytes,
        })
    }
}

/// Verify one verification record against a set of trusted public keys.
///
/// Pure and offline, with the same rules as
/// [`verify_receipt`](super::verify_receipt): canonical bytes (one trailing
/// newline is accepted), a trusted key that matches the embedded one, and an
/// Ed25519 signature under [`VERIFICATION_RECORD_SIGNING_DOMAIN`]. A run
/// receipt is not a verification record and is refused here; this function's
/// output is refused by `verify_receipt`.
pub fn verify_verification_record(
    bytes: &[u8],
    trusted_keys: &[TrustedReceiptKey],
) -> Result<VerifiedVerificationRecord, ReceiptError> {
    if bytes.len() > MAX_RECEIPT_BYTES {
        return Err(ReceiptError::Malformed("record is too large".into()));
    }
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| ReceiptError::Malformed(error.to_string()))?;
    if canonical_json(&value)? != bytes {
        return Err(ReceiptError::NotCanonical);
    }
    let format = value
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if format != VERIFICATION_RECORD_FORMAT {
        return Err(ReceiptError::UnsupportedFormat(format));
    }
    let envelope: RecordEnvelope = serde_json::from_value(value)
        .map_err(|error| ReceiptError::Malformed(error.to_string()))?;
    if envelope.algorithm != RECEIPT_SIGNATURE_ALGORITHM {
        return Err(ReceiptError::UnsupportedAlgorithm(envelope.algorithm));
    }
    let trusted = trusted_keys
        .iter()
        .find(|key| key.key_id() == envelope.key_id)
        .ok_or_else(|| ReceiptError::UntrustedKey(envelope.key_id.clone()))?;
    if lower_hex_decode(&envelope.public_key_hex).as_deref() != Some(trusted.public_key())
        || key_id_for(trusted.public_key()) != trusted.key_id()
    {
        return Err(ReceiptError::KeyMismatch);
    }
    let signature_bytes = lower_hex_decode(&envelope.signature_hex)
        .ok_or_else(|| ReceiptError::Malformed("signature is not lowercase hex".into()))?;
    let canonical_body = canonical_json(&envelope.record)?;
    let message = signing_message(
        VERIFICATION_RECORD_SIGNING_DOMAIN,
        &envelope.key_id,
        &canonical_body,
    );
    signature::UnparsedPublicKey::new(&signature::ED25519, trusted.public_key())
        .verify(&message, &signature_bytes)
        .map_err(|_| ReceiptError::BadSignature)?;
    // Only a body whose signature verified is interpreted.
    let schema_version = envelope
        .record
        .get("schema_version")
        .and_then(Value::as_u64)
        .and_then(|version| u32::try_from(version).ok())
        .ok_or_else(|| ReceiptError::Malformed("record has no schema version".into()))?;
    if schema_version != VERIFICATION_RECORD_SCHEMA_VERSION {
        return Err(ReceiptError::UnsupportedSchemaVersion(schema_version));
    }
    let record: VerificationRecord = serde_json::from_value(envelope.record)
        .map_err(|error| ReceiptError::Malformed(error.to_string()))?;
    check_consistency(&record)?;
    Ok(VerifiedVerificationRecord {
        record,
        key_id: envelope.key_id,
        record_hash: receipt_hash(bytes),
    })
}

impl crate::AgentKernelImpl {
    /// Sign a verification record for `agent_id`'s run with the installation
    /// receipt key. The kernel sets the record's identity fields itself: the
    /// schema version, a fresh record id, the agent id, the signing time and
    /// the link to the agent's latest run receipt.
    pub fn sign_verification_record(
        &self,
        agent_id: AgentId,
        mut record: VerificationRecord,
    ) -> Result<SignedVerificationRecord, ReceiptError> {
        let link = self
            .context_manager
            .last_run_receipt_link(agent_id)
            .map_err(|error| ReceiptError::Storage(error.to_string()))?;
        record.schema_version = VERIFICATION_RECORD_SCHEMA_VERSION;
        record.record_id = uuid::Uuid::new_v4().to_string();
        record.agent_id = agent_id.to_string();
        record.created_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        record.run_receipt_id = link.as_ref().map(|link| link.receipt_id.clone());
        record.run_receipt_hash = link.map(|link| link.receipt_hash);
        self.receipt_signer()?.sign_verification_record(&record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::verify_receipt;

    fn record() -> VerificationRecord {
        VerificationRecord {
            schema_version: VERIFICATION_RECORD_SCHEMA_VERSION,
            record_id: "r1".into(),
            agent_id: "a1".into(),
            conversation: "c1".into(),
            plan_version: 2,
            plan_digest: "sha256:aa".into(),
            done_digest: "sha256:bb".into(),
            verdict: "partially_verified".into(),
            repair_rounds: 1,
            checks: vec![
                VerificationCheck {
                    id: "c1".into(),
                    kind: "file_exists".into(),
                    status: "passed".into(),
                    manual: false,
                    reason: "the file exists".into(),
                    evidence: vec![VerificationEvidence {
                        kind: "file".into(),
                        reference: "notes.txt".into(),
                        digest: Some("sha256:cc".into()),
                    }],
                },
                VerificationCheck {
                    id: "c2".into(),
                    kind: "state_assertion".into(),
                    status: "not_verified".into(),
                    manual: true,
                    reason: "manual check".into(),
                    evidence: Vec::new(),
                },
                VerificationCheck {
                    id: "c3".into(),
                    kind: "tests_pass".into(),
                    status: "not_verified".into(),
                    manual: false,
                    reason: "no command backend".into(),
                    evidence: Vec::new(),
                },
            ],
            verifier_agent_id: Some("v1".into()),
            verifier_provider_id: Some("p".into()),
            verifier_model_id: Some("m".into()),
            verifier_receipt_ids: vec!["rr".into()],
            files_changed: vec!["notes.txt".into()],
            run_receipt_id: None,
            run_receipt_hash: None,
            created_at: "2026-01-01T00:00:00.000Z".into(),
        }
    }

    #[test]
    fn a_signed_record_verifies_and_is_canonical() {
        let (signer, _) = ReceiptSigner::generate().unwrap();
        let signed = signer.sign_verification_record(&record()).unwrap();
        let verified = verify_verification_record(&signed.bytes, &[signer.public_key()]).unwrap();
        assert_eq!(verified.record, record());
        assert_eq!(verified.record_hash, signed.record_hash);
        let value: Value = serde_json::from_slice(&signed.bytes).unwrap();
        assert_eq!(canonical_json(&value).unwrap(), signed.bytes);
        // Signing is deterministic for Ed25519: same record, same bytes.
        assert_eq!(
            signer.sign_verification_record(&record()).unwrap().bytes,
            signed.bytes
        );
    }

    #[test]
    fn tampering_with_any_field_fails_verification() {
        let (signer, _) = ReceiptSigner::generate().unwrap();
        let signed = signer.sign_verification_record(&record()).unwrap();
        let keys = [signer.public_key()];
        let text = String::from_utf8(signed.bytes.clone()).unwrap();
        for (from, to) in [
            ("\"not_verified\"", "\"passed\""),
            ("\"partially_verified\"", "\"verified\""),
            ("notes.txt", "other.txt"),
            ("\"plan_version\":2", "\"plan_version\":3"),
            ("sha256:cc", "sha256:dd"),
        ] {
            let tampered = text.replacen(from, to, 1);
            assert_ne!(tampered, text, "{from}");
            assert_eq!(
                verify_verification_record(tampered.as_bytes(), &keys),
                Err(ReceiptError::BadSignature),
                "{from}"
            );
        }
        // Reordered keys are not canonical.
        let value: Value = serde_json::from_slice(&signed.bytes).unwrap();
        let pretty = serde_json::to_vec_pretty(&value).unwrap();
        assert_eq!(
            verify_verification_record(&pretty, &keys),
            Err(ReceiptError::NotCanonical)
        );
        // Another installation's key is not trusted.
        let (other, _) = ReceiptSigner::generate().unwrap();
        assert!(matches!(
            verify_verification_record(&signed.bytes, &[other.public_key()]),
            Err(ReceiptError::UntrustedKey(_))
        ));
    }

    #[test]
    fn records_and_receipts_cannot_stand_in_for_each_other() {
        let (signer, _) = ReceiptSigner::generate().unwrap();
        let keys = [signer.public_key()];
        let signed = signer.sign_verification_record(&record()).unwrap();
        assert!(matches!(
            verify_receipt(&signed.bytes, &keys),
            Err(ReceiptError::Malformed(_) | ReceiptError::UnsupportedFormat(_))
        ));
        // The same body signed under the receipt domain does not verify as a
        // record, even with the record format written on the envelope.
        let body = serde_json::to_value(record()).unwrap();
        let canonical_body = canonical_json(&body).unwrap();
        let message = signing_message(
            crate::receipt::RECEIPT_SIGNING_DOMAIN,
            signer.key_id(),
            &canonical_body,
        );
        let envelope = RecordEnvelope {
            format: VERIFICATION_RECORD_FORMAT.into(),
            algorithm: RECEIPT_SIGNATURE_ALGORITHM.into(),
            key_id: signer.key_id().to_string(),
            public_key_hex: hex_encode(signer.public_key().public_key()),
            record: body,
            signature_hex: hex_encode(signer.sign_message(&message).as_ref()),
        };
        let bytes = canonical_json(&serde_json::to_value(&envelope).unwrap()).unwrap();
        assert_eq!(
            verify_verification_record(&bytes, &keys),
            Err(ReceiptError::BadSignature)
        );
    }

    #[test]
    fn an_inconsistent_record_is_refused() {
        let (signer, _) = ReceiptSigner::generate().unwrap();
        let mut wrong_verdict = record();
        wrong_verdict.verdict = "verified".into();
        assert!(matches!(
            signer.sign_verification_record(&wrong_verdict),
            Err(ReceiptError::Malformed(_))
        ));
        let mut manual_passed = record();
        manual_passed.checks[1].status = "passed".into();
        assert!(matches!(
            signer.sign_verification_record(&manual_passed),
            Err(ReceiptError::Malformed(_))
        ));
        let mut failed = record();
        failed.checks[0].status = "failed".into();
        failed.verdict = "failed".into();
        assert!(signer.sign_verification_record(&failed).is_ok());
    }
}
