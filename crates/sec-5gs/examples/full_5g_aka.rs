//! 5G AKA with all four roles in one process: ARPF -> AUSF -> SEAF <-> UE, then the key hierarchy down to the radio keys.
//!
//! Run: `cargo run -p sec-5gs --example full_5g_aka`

use sec_5gs::{
    SnName,
    aka5g::{Arpf, Ausf, Seaf, Ue, decide},
    annex_a::{Abba, kgnb},
    supi::Supi,
};
use sec_aka::{
    milenage::{Milenage, Opc},
    sqn::ArraySqnPolicy,
};
use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::{Key128, Plmn, Rand};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let k = Key128::from_hex("465b5ce8b199b49faa5f0a2ee238a6bc", "K")?;
    let opc = Opc::from_hex("cd63cb71954a9f4e48a5994e37a02baf")?;
    let snn = SnName::from_plmn(&Plmn::new("001", "01")?);
    let supi = Supi::imsi("001010000000001")?;
    let rand = Rand::from_hex("23553cbe9637a89d218ae64dae47bf35")?;

    // home network: 5G HE AV, then the AUSF turns it into the SE AV for the SEAF
    let he = Arpf::new(Milenage::new(&k, &opc)).generate_he_av(
        &snn,
        &rand,
        &[0, 0, 0, 0, 0, 0x20],
        &[0, 0],
    );
    let (se, pending) = Ausf::derive_se_av(he, &snn);
    println!(
        "SEAF receives RAND {} AUTN {} HXRES* {}",
        se.rand.to_hex(),
        se.autn.to_hex(),
        se.hxres_star.to_hex()
    );

    // UE: USIM checks AUTN, the ME derives RES*, KAUSF, KSEAF
    let mut ue = Ue::new(Milenage::new(&k, &opc), ArraySqnPolicy::profile());
    let ue_out = ue
        .respond(&snn, &se.rand, &se.autn)
        .map_err(|e| e.to_string())?;
    println!("UE answers RES* {}", ue_out.res_star.to_hex());

    // SEAF and AUSF check RES*; the SEAF decides
    let seaf_ok = Seaf::check_hres_star(&se.rand, &ue_out.res_star, &se.hxres_star);
    let confirmed = decide(seaf_ok, pending.confirm(&ue_out.res_star))?;
    let abba = Abba::default();
    let kamf = Seaf::derive_kamf(confirmed.kseaf, &supi, &abba);
    assert_eq!(kamf, ue_out.kamf(&supi, &abba), "UE and network share KAMF");

    // keys below KAMF
    let nas = kamf.nas_keys(CipherAlg::Aes, IntegrityAlg::Aes);
    let kgnb = kgnb(&kamf, 0);
    let as_keys = kgnb.as_keys(CipherAlg::Aes, IntegrityAlg::Aes);
    println!("KAMF {}", kamf.to_hex());
    println!("KNASenc {} KNASint {}", nas.enc.to_hex(), nas.int.to_hex());
    println!("KgNB {}", kgnb.to_hex());
    println!(
        "KRRCenc {} KUPenc {}",
        as_keys.rrc_enc.to_hex(),
        as_keys.up_enc.to_hex()
    );
    Ok(())
}
