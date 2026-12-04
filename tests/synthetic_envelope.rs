//! Structural pipeline test of an independently generated synthetic envelope.
//! The Rust path is still untrusted: the external fixture oracle verifies
//! cryptographic bytes, not this application. No test root is installed.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use egressio_evidence::{evidence_frame::{self, FrameVisitor, Reject, UntrustedChunk, UntrustedHeader}, jws, manifest, payload, revision_plan};
use serde_json::Value;

#[derive(Default)]
struct Visitor {
    manifest: Option<manifest::UntrustedManifest>,
    sequences: Vec<u64>,
}
impl FrameVisitor for Visitor {
    fn header(&mut self, h: UntrustedHeader<'_>) -> Result<(), Reject> {
        let cert = jws::parse_untrusted(h.certificate_jws, jws::ObjectKind::Signer).map_err(|_| Reject)?;
        assert!(!cert.payload().is_empty());
        let signed = jws::parse_untrusted(h.manifest_jws, jws::ObjectKind::Manifest).map_err(|_| Reject)?;
        self.manifest = Some(manifest::parse_untrusted(signed.payload()).map_err(|_| Reject)?);
        Ok(())
    }
    fn chunk(&mut self, c: UntrustedChunk<'_>) -> Result<(), Reject> {
        let m = self.manifest.as_ref().ok_or(Reject)?;
        let d = m.descriptors().iter().find(|d| d.binding().sequence() == c.sequence).ok_or(Reject)?;
        assert_eq!(d.bytes() as usize, c.body.len());
        self.sequences.push(c.sequence);
        Ok(())
    }
}

#[test]
fn independent_synthetic_envelope_structural_pipeline() {
    let f: Value = serde_json::from_str(include_str!("../fixtures/synthetic-envelope-v1.json")).unwrap();
    assert_eq!(f["test_only"], true);
    let mut frame = evidence_frame::MAGIC.to_vec();
    for field in ["manifest_jws", "certificate_jws"] {
        let bytes = f[field].as_str().unwrap().as_bytes();
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(bytes);
    }
    let body = URL_SAFE_NO_PAD.decode(f["chunk_body_b64"].as_str().unwrap()).unwrap();
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(&1u64.to_be_bytes());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    assert_eq!(frame.len() as u64, f["frame_bytes"].as_u64().unwrap());
    let mut visitor = Visitor::default();
    let summary = evidence_frame::read_untrusted(frame.as_slice(), &mut visitor).unwrap();
    assert_eq!(summary.included_chunks, 1);
    let m = visitor.manifest.as_ref().unwrap();
    assert_eq!(m.identity().site(), "shop.example.invalid:8443");
    assert_eq!(m.descriptors()[0].binding().aad(), serde_json::to_vec(&f["binding"]).unwrap());
    let plan = revision_plan::plan_untrusted(&[revision_plan::Candidate {
        manifest: m, supplied_sequences: &visitor.sequences,
    }]).unwrap();
    assert_eq!(plan.chunks.len(), 1);
    assert_eq!(plan.chunks[0].local, revision_plan::LocalAvailability::Present);
    // Plaintext comes from the test fixture, NOT from the Rust frame reader.
    let plaintext = serde_json::to_vec(&f["payload"]).unwrap();
    let result = payload::validate_synthetic(&[payload::Candidate {
        manifest: m, sequence: 1, plaintext: &plaintext,
    }]).unwrap();
    assert_eq!(result.unique_records, 1);
    assert_eq!(result.records_with_keys, 1);
}
