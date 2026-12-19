use ic_agent::Identity;
use teevm_client::{identity_ed25519, identity_from_pem, identity_secp256k1};

const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIMjE/+EsQZBcWJL1P3h+q7VFdimC7UNK38OvJb4RgdLD\n-----END PRIVATE KEY-----\n";

#[test]
fn identities_are_distinct_and_pem_parses() {
    let ed = identity_ed25519([1u8; 32]);
    let ed_again = identity_ed25519([1u8; 32]);
    assert_eq!(ed.sender().unwrap(), ed_again.sender().unwrap());
    assert_ne!(ed.sender().unwrap(), identity_ed25519([2u8; 32]).sender().unwrap());

    let secp = identity_secp256k1([1u8; 32]).unwrap();
    assert_ne!(secp.sender().unwrap(), ed.sender().unwrap());
    assert!(identity_secp256k1([0u8; 32]).is_err());

    let from_pem = identity_from_pem(PEM.as_bytes()).unwrap();
    assert_ne!(from_pem.sender().unwrap(), ed.sender().unwrap());
}
