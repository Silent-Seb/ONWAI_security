//! SUCI: the UE conceals its MSIN with ECIES profile A, the home network de-conceals it; every encoding is shown.
//!
//! Run: `cargo run -p sec-suci --example suci_roundtrip`

use sec_core::{Plmn, rng::OsRng};
use sec_suci::{HomeNetworkKey, RoutingIndicator, Scheme, Subscriber, conceal, deconceal, ecies};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // the home network's key pair (the public key is provisioned in the USIM, the private key stays in the SIDF)
    let private = ecies::generate_private_key(ecies::Profile::A, &mut OsRng);
    let key = HomeNetworkKey {
        id: 1,
        public: ecies::public_key(ecies::Profile::A, &private)?,
    };

    let subscriber = Subscriber::imsi(Plmn::new("274", "012")?, "001002086")?;
    let suci = conceal(
        &subscriber,
        Scheme::ProfileA,
        &RoutingIndicator::default(),
        Some(&key),
        &mut OsRng,
    )?;
    println!("SUCI (text)   {suci}");
    println!("SUCI (NAI)    {}", suci.to_nai()?);
    println!(
        "5GS identity  {}",
        sec_core::hex::encode(&suci.to_lv_e().unwrap())
    );

    let back = deconceal(&suci, Some(&private))?;
    assert_eq!(back, subscriber);
    println!("SIDF recovers {}", back.supi());

    // a second concealment of the same SUPI is unlinkable to the first
    let again = conceal(
        &subscriber,
        Scheme::ProfileA,
        &RoutingIndicator::default(),
        Some(&key),
        &mut OsRng,
    )?;
    assert_ne!(again.scheme_output, suci.scheme_output);
    Ok(())
}
