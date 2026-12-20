#![cfg(feature = "prove")]

use ic_agent::Identity as _;
use teevm_wasi_p3::Identity;

#[test]
fn identities_match_ic_agent_principals() {
    let ed = Identity::ed25519([0x51; 32]);
    let agent = teevm_agent_ed25519([0x51; 32]);
    assert_eq!(ed.sender(), agent);

    let secp = Identity::secp256k1([0x51; 32]).unwrap();
    let agent = teevm_agent_secp256k1([0x51; 32]);
    assert_eq!(secp.sender(), agent);
    assert_ne!(ed.sender(), secp.sender());
    assert!(Identity::secp256k1([0; 32]).is_err());
    assert_eq!(Identity::anonymous().sender(), candid::Principal::anonymous());
}

fn teevm_agent_ed25519(seed: [u8; 32]) -> candid::Principal {
    ic_agent::identity::BasicIdentity::from_raw_key(&seed).sender().unwrap()
}

fn teevm_agent_secp256k1(secret: [u8; 32]) -> candid::Principal {
    let key = k256::SecretKey::from_slice(&secret).unwrap();
    ic_agent::identity::Secp256k1Identity::from_private_key(key)
        .sender()
        .unwrap()
}
