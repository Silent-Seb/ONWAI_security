//! 4G EPS AKA with HSS, MME and UE in one process, then the key hierarchy: NAS keys, KeNB, the NH chain of a handover.
//!
//! Run: `cargo run -p sec-eps --example full_4g_eps`

use sec_aka::{
    milenage::{Milenage, Opc},
    sqn::ArraySqnPolicy,
};
use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::{Key128, Plmn, Rand};
use sec_eps::{
    aka::{Hss, Ue, check_res},
    annex_a::AlgType,
    hierarchy::AsKeyChain,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let k = Key128::from_hex("465b5ce8b199b49faa5f0a2ee238a6bc", "K")?;
    let opc = Opc::from_hex("cd63cb71954a9f4e48a5994e37a02baf")?;
    let plmn = Plmn::new("001", "01")?;
    let rand = Rand::from_hex("23553cbe9637a89d218ae64dae47bf35")?;

    // HSS: the EPS authentication vector for the serving network (the AMF separation bit is forced to 1)
    let hss = Hss::new(Milenage::new(&k, &opc));
    let av = hss.generate(&plmn, &rand, &[0, 0, 0, 0, 0, 0x20], &[0x80, 0x00]);
    println!(
        "MME receives RAND {} AUTN {}",
        av.rand.to_hex(),
        av.autn.to_hex()
    );

    // UE: the USIM checks AUTN, the ME derives KASME with the serving network identity
    let mut ue = Ue::new(Milenage::new(&k, &opc), ArraySqnPolicy::profile());
    let ok = ue
        .authenticate(&plmn, &av.rand, &av.autn)
        .map_err(|e| e.to_string())?;
    assert!(check_res(&av.xres, &ok.res), "MME accepts RES");
    assert_eq!(ok.kasme, av.kasme, "UE and network share KASME");
    println!("KASME {}", ok.kasme.to_hex());

    // NAS and AS keys with EEA2 / EIA2
    let nas = av.kasme.nas_keys(CipherAlg::Aes, IntegrityAlg::Aes);
    println!("KNASenc {} KNASint {}", nas.enc.to_hex(), nas.int.to_hex());
    let mut network = AsKeyChain::new(av.kasme.clone(), 0);
    let mut device = AsKeyChain::new(ok.kasme.clone(), 0);
    println!("KeNB {}", network.kenb().to_hex());
    let rrc = network.kenb().as_keys(CipherAlg::Aes, IntegrityAlg::Aes);
    println!(
        "KRRCint {} (type {:?})",
        rrc.rrc_int.to_hex(),
        AlgType::RrcInt
    );

    // a handover: the MME gives the target eNB the next {NH, NCC}; the UE follows the chain from the NCC in the command
    let (nh, ncc) = {
        let (nh, ncc) = network.next_hop();
        (nh.clone(), ncc)
    };
    let (pci, earfcn) = (42, 6300);
    let target_kenb = device.handover(pci, earfcn, ncc)?;
    println!(
        "NH (NCC {ncc}) {}  KeNB* of the target {}",
        nh.to_hex(),
        target_kenb.to_hex()
    );
    Ok(())
}
