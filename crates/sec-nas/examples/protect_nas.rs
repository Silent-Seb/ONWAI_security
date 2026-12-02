//! NAS security between a UE and an AMF: a SECURITY MODE COMMAND with a new context, ciphered messages in both directions, and what a
//! receiver does with a tampered or replayed message.
//!
//! Run: `cargo run -p sec-nas --example protect_nas`

use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::Key128;
use sec_nas::{Connection, Endpoint, Generation, HeaderType, Keys, Role, names};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = Keys {
        int_key: Key128::from_hex("21e45a84f673500e5b84f534367398eb", "KNASint")?,
        enc_key: Key128::from_hex("bea5a7e910aff931adadefe20ab1d9d2", "KNASenc")?,
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    };
    let mut amf = Endpoint::new(
        Generation::Nr,
        Role::Network,
        Connection::ThreeGpp,
        keys.clone(),
    );
    let mut ue = Endpoint::new(Generation::Nr, Role::Ue, Connection::ThreeGpp, keys);

    // the SECURITY MODE COMMAND is integrity protected with the new context (not ciphered); the UE answers ciphered
    let smc = amf.send(
        HeaderType::IntegrityProtectedNewContext,
        &[0x7E, 0x00, 0x5D, 0x02, 0x00, 0x04, 0xF0, 0xF0, 0xF0, 0xF0],
    )?;
    println!("SMC on the wire        {}", sec_core::hex::encode(&smc));
    println!(
        "UE reads               {}",
        names::describe_5gs(&ue.receive(&smc)?.plain)
    );
    let complete = ue.send(
        HeaderType::IntegrityProtectedAndCipheredNewContext,
        &[0x7E, 0x00, 0x5E],
    )?;
    println!(
        "complete on the wire   {}",
        sec_core::hex::encode(&complete)
    );
    println!(
        "AMF reads              {}",
        names::describe_5gs(&amf.receive(&complete)?.plain)
    );

    // a ciphered downlink message, then a tampered copy and a replay
    let accept = amf.send(
        HeaderType::IntegrityProtectedAndCiphered,
        &[0x7E, 0x00, 0x42, 0x01, 0x01],
    )?;
    let mut tampered = accept.clone();
    *tampered.last_mut().unwrap() ^= 1;
    println!("tampered message       {:?}", ue.receive(&tampered).err());
    println!(
        "original               {}",
        names::describe_5gs(&ue.receive(&accept)?.plain)
    );
    println!("replay                 {:?}", ue.receive(&accept).err());
    Ok(())
}
