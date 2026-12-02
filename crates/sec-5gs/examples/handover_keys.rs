//! An N2 handover with a horizontal KAMF derivation: the source AMF, the target AMF, the target gNB and the UE derive their keys side by
//! side and end with the same KgNB. Then the UE moves to EPS (key mapping of clause 8.6).
//!
//! Run: `cargo run -p sec-5gs --example handover_keys`

use sec_5gs::{
    annex_a::{RanTarget, kng_ran_star},
    handover::{N2KeyHandling, NasContext, SourceAmf, target_amf_n2, ue_n2_handover},
    hierarchy::AsKeyChain,
    interworking::handover_to_eps,
    keys::Kamf,
    nas_container::{KeySetType, NgKsi},
};
use sec_ciphers::{CipherAlg, IntegrityAlg};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let kamf = Kamf::new([0x42; 32]);
    let context = NasContext {
        kamf: kamf.clone(),
        ngksi: NgKsi::new(0, KeySetType::Native)?,
        ul_count: 10,
        dl_count: 20,
        enc: CipherAlg::Aes,
        int: IntegrityAlg::Aes,
    };
    let chain = AsKeyChain::new(kamf.clone(), 3);

    // source AMF: local policy says "derive KAMF' horizontally"; the target AMF puts the change into an Intra N1 container with a NAS MAC
    let mut source = SourceAmf {
        context: context.clone(),
        chain: chain.clone(),
    };
    let transfer = source.n2_handover(N2KeyHandling::Horizontal);
    let target = target_amf_n2(&transfer, CipherAlg::Aes, IntegrityAlg::Aes, false)?;
    let container = target.container.expect("a new KAMF needs a container");
    println!(
        "Intra N1 container {}",
        sec_core::hex::encode(&container.to_bytes())
    );

    // the target gNB derives KNG-RAN* from {NH, NCC} for its cell; the UE verifies the container and derives the same key
    let (pci, arfcn) = (7, 632_628);
    let ran = kng_ran_star(target.to_ran.nh.expose(), RanTarget::Gnb, pci, arfcn)?;
    let ue = ue_n2_handover(
        &NasContext {
            dl_count: 19,
            ..context
        },
        &chain,
        Some(&container),
        target.to_ran.ncc,
        target.to_ran.nsci,
        3,
        RanTarget::Gnb,
        pci,
        arfcn,
    )?;
    assert_eq!(ue.chain.kgnb().to_hex(), ran.to_hex());
    println!("KgNB at the gNB and at the UE: {}", ran.to_hex());

    // then the UE moves to EPS: the AMF maps its context (K'ASME, KeNB and {NH, NCC = 2} for the target MME)
    let to_eps = handover_to_eps(&ue.context.kamf, ue.context.ngksi, ue.context.ul_count, 21)?;
    println!(
        "K'ASME {}  NCC {}",
        to_eps.mapped.kasme.to_hex(),
        to_eps.ncc
    );
    Ok(())
}
