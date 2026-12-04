//! Public API regression: full-format test roots/signers are rejected
//! even though the fixture uses the real production JWS types.
use egressio_evidence::jws::{self, Error, ObjectKind};
use serde_json::Value;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

#[test]
fn public_fixture_keys_are_rejected_by_production_entry_points() {
    let f: Value = serde_json::from_str(include_str!("../fixtures/synthetic-envelope-v1.json")).unwrap();
    for (field, kind) in [("certificate_jws", ObjectKind::Signer), ("manifest_jws", ObjectKind::Manifest)] {
        let wire = f[field].as_str().unwrap();
        assert!(matches!(jws::parse_untrusted(wire.as_bytes(), kind), Err(Error::PublicFixtureKey)));
        let header = URL_SAFE_NO_PAD.decode(wire.split('.').next().unwrap()).unwrap();
        let h: Value = serde_json::from_slice(&header).unwrap();
        let kid: [u8;32] = URL_SAFE_NO_PAD.decode(h["kid"].as_str().unwrap()).unwrap().try_into().unwrap();
        assert_eq!(jws::reject_public_fixture_key(&kid), Err(Error::PublicFixtureKey));
    }
    let f: Value = serde_json::from_str(include_str!("../fixtures/jws-serialization-v1.json")).unwrap();
    let kid: [u8;32] = URL_SAFE_NO_PAD.decode(f["kid"].as_str().unwrap()).unwrap().try_into().unwrap();
    assert_eq!(jws::reject_public_fixture_key(&kid), Err(Error::PublicFixtureKey));
    assert_eq!(jws::reject_public_fixture_key(&[1;32]), Ok(()));
}
