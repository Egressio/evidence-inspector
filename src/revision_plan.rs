//! Structural planning across revisions of one recipient artifact.
//! No authenticity or digest verification. Supplied sequence numbers must
//! eventually come from authenticated, digest-checked bodies, not filenames.
//! These plans may be used for development only; never grant decryption or
//! treat a claimed gap as genuine without verifying every selected manifest.
use crate::manifest::{Availability, Descriptor, State, UntrustedManifest};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

// Proposed per-selection development bounds; no change to the wire ceilings.
pub const MAX_REVISIONS: usize = 32;
pub const MAX_UNIQUE_CHUNKS: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Empty,
    Limit,
    Identity,
    ConflictingRevision,
    ConflictingDescriptor,
    DuplicateBody,
    UnexpectedBody,
    MissingRequiredBody,
    MissingLatestDescriptor,
    AvailabilityRegression,
    StateRegression,
    ChunkAfterFinal,
    IssueTimeRegression,
    FinalBoundsChanged,
    ObservationStartRegression,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Untrusted revision plan: {self:?}")
    }
}
impl std::error::Error for Error {}

/// The caller must later authenticate the exact canonical claims retained by
/// the parser and check each supplied ciphertext body independently. This
/// type is only a structural input.
pub struct Candidate<'a> {
    pub manifest: &'a UntrustedManifest,
    pub supplied_sequences: &'a [u64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalAvailability {
    Present,
    PresentHistorical,
    ClaimedUnavailable,
}
pub struct PlannedChunk<'a> {
    pub descriptor: &'a Descriptor,
    pub local: LocalAvailability,
}
pub struct UntrustedPlan<'a> {
    pub latest: &'a UntrustedManifest,
    pub chunks: Vec<PlannedChunk<'a>>,
    pub selected_revisions: Vec<u64>,
}

/// Build a provisional union in a single immutable artifact namespace.
/// Required chunks are the union of "available" declarations in every
/// selected manifest, irrespective of later service expiry/deletion.
/// No body bytes or manifest copies are retained by the planner.
pub fn plan_untrusted<'a>(candidates: &[Candidate<'a>]) -> Result<UntrustedPlan<'a>, Error> {
    if candidates.is_empty() { return Err(Error::Empty); }
    if candidates.len() > MAX_REVISIONS { return Err(Error::Limit); }
    let identity = candidates[0].manifest.identity();
    let mut manifests: BTreeMap<u64, &'a UntrustedManifest> = BTreeMap::new();
    let mut descriptors: BTreeMap<u64, &'a Descriptor> = BTreeMap::new();
    let mut required = BTreeSet::new();
    let mut present = BTreeSet::new();
    for c in candidates {
        let m = c.manifest;
        if m.identity() != identity { return Err(Error::Identity); }
        if let Some(old) = manifests.insert(m.revision(), m) {
            // Compare exact canonical claims (not merely descriptors). Different
            // signatures over identical claims may be legitimate; their trust
            // must still be checked independently by the eventual verifier.
            if old.claims() != m.claims() { return Err(Error::ConflictingRevision); }
        }
        let mut own = BTreeSet::new();
        for seq in c.supplied_sequences {
            if !own.insert(*seq) { return Err(Error::DuplicateBody); }
            if m.descriptors().binary_search_by_key(seq, |d| d.binding().sequence()).is_err() {
                return Err(Error::UnexpectedBody);
            }
            present.insert(*seq);
        }
        for d in m.descriptors() {
            let seq = d.binding().sequence();
            if let Some(old) = descriptors.get(&seq) {
                if !old.same_immutable(d) { return Err(Error::ConflictingDescriptor); }
            } else {
                if descriptors.len() == MAX_UNIQUE_CHUNKS { return Err(Error::Limit); }
                descriptors.insert(seq, d);
            }
            if d.availability() == Availability::Available {
                required.insert(seq);
            }
        }
    }
    // Compare every adjacent selected revision in numeric order, irrespective
    // of selection order. Missing intermediate revisions cannot be inferred.
    let mut previous: Option<&UntrustedManifest> = None;
    for &current in manifests.values() {
        if let Some(old) = previous {
            if current.issued_ms() < old.issued_ms() { return Err(Error::IssueTimeRegression); }
            if current.state() < old.state() { return Err(Error::StateRegression); }
            if current.observation_bounds().0 < old.observation_bounds().0 {
                return Err(Error::ObservationStartRegression);
            }
            if old.state() == State::Final {
                if current.observation_bounds() != old.observation_bounds() {
                    return Err(Error::FinalBoundsChanged);
                }
                if current.descriptors().len() > old.descriptors().len() {
                    return Err(Error::ChunkAfterFinal);
                }
            }
            for d in old.descriptors() {
                let seq = d.binding().sequence();
                let i = current.descriptors().binary_search_by_key(&seq, |d| d.binding().sequence())
                    .map_err(|_| Error::MissingLatestDescriptor)?;
                let next = &current.descriptors()[i];
                // Expiry may be followed by explicit deletion, never the
                // reverse. Deletion is terminal; neither state can restore
                // service availability. Local historical copies are unaffected.
                if matches!((d.availability(), next.availability()),
                    (Availability::Expired, Availability::Available)
                    | (Availability::Deleted, Availability::Available | Availability::Expired)) {
                    return Err(Error::AvailabilityRegression);
                }
            }
            if old.state() == State::Final && current.descriptors().iter().any(|d| {
                old.descriptors().binary_search_by_key(&d.binding().sequence(), |p| p.binding().sequence()).is_err()
            }) { return Err(Error::ChunkAfterFinal); }
        }
        previous = Some(current);
    }
    let latest = *manifests.last_key_value().ok_or(Error::Empty)?.1;
    // The draft requires explicit signed availability for historical chunks
    // while the manifest exists. Silence in a later revision is not expiry.
    for seq in descriptors.keys() {
        if latest.descriptors().binary_search_by_key(seq, |d| d.binding().sequence()).is_err() {
            return Err(Error::MissingLatestDescriptor);
        }
    }
    if !required.is_subset(&present) {
        return Err(Error::MissingRequiredBody);
    }
    let chunks = latest.descriptors().iter().map(|d| {
        let exists = present.contains(&d.binding().sequence());
        let local = match (exists, d.availability()) {
            (true, Availability::Available) => LocalAvailability::Present,
            (true, _) => LocalAvailability::PresentHistorical,
            (false, _) => LocalAvailability::ClaimedUnavailable,
        };
        PlannedChunk { descriptor: d, local }
    }).collect();
    Ok(UntrustedPlan {
        latest,
        chunks,
        selected_revisions: manifests.keys().copied().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value,json};
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    fn manifest(rev: u64, chunks: &[(u64,&str)]) -> Value {
        let kid=URL_SAFE_NO_PAD.encode([1;32]);
        let desc: Vec<_>=chunks.iter().map(|(seq,avail)|json!({
            "binding":{"profile":"egressio-evidence-v1","tenant":"t1","site":"example.invalid",
                "incident":"i1","chain":"c1","artifact":"a1","capture":"c2","recipient_revision":"1",
                "recipient_kid":kid,"sequence":seq.to_string(),"scope_id":"s1",
                "start_ms":"10","end_ms":"20","payload_schema":"records-v2"},
            "bytes":"49","sha256":URL_SAFE_NO_PAD.encode([2;32]),"published_ms":"30","availability":avail
        })).collect();
        json!({"profile":"egressio-evidence-v1","issuer":"issuer-test","issued_ms":"40",
            "tenant":"t1","site":"example.invalid","incident":"i1","chain":"c1","artifact":"a1","capture":"c2",
            "recipient_revision":"1","recipient_kid":kid,"revision":rev.to_string(),"scope_id":"s1",
            "scope_label":"redacted","observation_start_ms":"10","observation_end_ms":"20",
            "state":if rev<6 {"draining"} else {"final"},"coverage":[],"chunks":desc})
    }
    fn parse(v: &Value) -> UntrustedManifest {
        crate::manifest::parse_untrusted(&crate::canonical_json::test_encode(v)).unwrap()
    }
    fn input<'a>(m: &'a UntrustedManifest, seq: &'a [u64]) -> Candidate<'a> {
        Candidate { manifest:m, supplied_sequences:seq }
    }
    #[test]
    fn historical_union_and_latest_alone() {
        let a=parse(&manifest(3,&[(1,"available"),(2,"available"),(3,"available"),(4,"available"),(5,"available")]));
        let b=parse(&manifest(6,&[(1,"expired"),(2,"expired"),(3,"available"),(4,"available"),(5,"available"),(6,"available"),(7,"available")]));
        let p=plan_untrusted(&[input(&b,&[3,4,5,6,7]),input(&a,&[1,2,3,4,5])]).unwrap();
        assert_eq!(p.latest.revision(),6);
        assert_eq!(p.selected_revisions,[3,6]);
        assert_eq!(p.chunks.len(),7);
        assert_eq!(p.chunks[0].local,LocalAvailability::PresentHistorical);
        assert_eq!(p.chunks[1].local,LocalAvailability::PresentHistorical);
        assert_eq!(p.chunks[6].local,LocalAvailability::Present);
        let p=plan_untrusted(&[input(&b,&[3,4,5,6,7])]).unwrap();
        assert_eq!(p.chunks[0].local,LocalAvailability::ClaimedUnavailable);
        assert_eq!(p.chunks[1].local,LocalAvailability::ClaimedUnavailable);
    }
    #[test]
    fn recover_required_from_other_selected_revision_but_never_waive_it() {
        let a=parse(&manifest(3,&[(1,"available"),(2,"available")]));
        let b=parse(&manifest(6,&[(1,"expired"),(2,"available")]));
        assert!(plan_untrusted(&[input(&a,&[1]),input(&b,&[2])]).is_ok());
        assert_eq!(plan_untrusted(&[input(&a,&[2]),input(&b,&[2])]).err(),Some(Error::MissingRequiredBody));
        assert_eq!(plan_untrusted(&[input(&a,&[1,1,2])]).err(),Some(Error::DuplicateBody));
        assert_eq!(plan_untrusted(&[input(&a,&[1,2,3])]).err(),Some(Error::UnexpectedBody));
    }
    #[test]
    fn conflicts_include_all_claims_and_immutable_descriptor_fields() {
        let a=parse(&manifest(3,&[(1,"available")]));
        let mut v=manifest(3,&[(1,"available")]); v["scope_label"]=json!("different");
        let b=parse(&v);
        assert_eq!(plan_untrusted(&[input(&a,&[1]),input(&b,&[1])]).err(),Some(Error::ConflictingRevision));
        let mut v=manifest(6,&[(1,"expired")]); v["chunks"][0]["published_ms"]=json!("31");
        let b=parse(&v);
        assert_eq!(plan_untrusted(&[input(&a,&[1]),input(&b,&[])]).err(),Some(Error::ConflictingDescriptor));
        let b=parse(&manifest(6,&[]));
        assert_eq!(plan_untrusted(&[input(&a,&[1]),input(&b,&[])]).err(),Some(Error::MissingLatestDescriptor));
        let mut v=manifest(6,&[]); v["tenant"]=json!("different");
        let b=parse(&v);
        assert_eq!(plan_untrusted(&[input(&a,&[1]),input(&b,&[])]).err(),Some(Error::Identity));
    }
    #[test]
    fn rejects_invalid_history_in_revision_order() {
        let a = parse(&manifest(3,&[(1,"expired")]));
        let b = parse(&manifest(6,&[(1,"available")]));
        assert_eq!(plan_untrusted(&[input(&b,&[1]),input(&a,&[])]).err(),Some(Error::AvailabilityRegression));
        let a = parse(&manifest(3,&[(1,"deleted")]));
        assert_eq!(plan_untrusted(&[input(&a,&[]),input(&b,&[1])]).err(),Some(Error::AvailabilityRegression));

        let mut v=manifest(3,&[(1,"available")]); v["state"]=json!("final");
        let a=parse(&v);
        let b=parse(&manifest(6,&[(1,"available"),(2,"available")]));
        assert_eq!(plan_untrusted(&[input(&a,&[1]),input(&b,&[1,2])]).err(),Some(Error::ChunkAfterFinal));
        let mut v=manifest(6,&[(1,"available")]); v["state"]=json!("draining");
        let b=parse(&v);
        assert_eq!(plan_untrusted(&[input(&a,&[1]),input(&b,&[1])]).err(),Some(Error::StateRegression));
        let mut v=manifest(6,&[(1,"available")]); v["issued_ms"]=json!("39");
        let b=parse(&v);
        assert_eq!(plan_untrusted(&[input(&b,&[1]),input(&a,&[1])]).err(),Some(Error::IssueTimeRegression));
        let mut v=manifest(6,&[(1,"expired")]); v["observation_end_ms"]=json!("21");
        let b=parse(&v);
        assert_eq!(plan_untrusted(&[input(&a,&[1]),input(&b,&[])]).err(),Some(Error::FinalBoundsChanged));
        let b=parse(&manifest(6,&[(1,"expired")]));
        assert!(plan_untrusted(&[input(&a,&[1]),input(&b,&[])]).is_ok());
    }

    #[test]
    fn observation_start_never_moves_backwards_before_final() {
        let a = parse(&manifest(3,&[(1,"available")]));
        let mut v = manifest(4,&[(1,"available")]);
        v["observation_start_ms"] = json!("5");
        let b = parse(&v);
        assert_eq!(
            plan_untrusted(&[input(&b,&[1]),input(&a,&[1])]).err(),
            Some(Error::ObservationStartRegression)
        );
        let b = parse(&manifest(4,&[(1,"available")]));
        assert!(plan_untrusted(&[input(&a,&[1]),input(&b,&[1])]).is_ok());
    }

    #[test]
    fn availability_transitions_are_monotonic() {
        for old in ["available","expired","deleted"] {
            for new in ["available","expired","deleted"] {
                let a = parse(&manifest(3,&[(1,old)]));
                let b = parse(&manifest(4,&[(1,new)]));
                let allowed = matches!((old,new),
                    ("available",_) | ("expired","expired" | "deleted") | ("deleted","deleted"));
                let result = plan_untrusted(&[input(&b,&[1]),input(&a,&[1])]);
                if allowed {
                    assert!(result.is_ok(), "{old} -> {new}");
                } else {
                    assert_eq!(result.err(),Some(Error::AvailabilityRegression),"{old} -> {new}");
                }
            }
        }
    }

}
