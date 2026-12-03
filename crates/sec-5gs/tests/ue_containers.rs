//! The SOR and UE parameters update transparent containers (TS 24.501 9.11.3.51, 9.11.3.53A): the octet layout of the figures, the
//! MACs against the Annex A functions, the receiver rules of the UE, and malformed input.

use sec_5gs::{
    Error,
    annex_a::{sor_mac_iausf, sor_mac_iue, upu_mac_iausf, upu_mac_iue},
    keys::Kausf,
    sor_upu::{SorAusf, SorUe, UpuAusf, UpuUe},
    ue_containers::{
        DataSet, ListType, SorDl, SorHeaderDl, SorHeaderUl, SorUl, UpuDl, UpuHeaderDl, UpuUl,
        encode_data_sets, parse_data_sets,
    },
};

const IEI: Option<u8> = Some(0x73);

fn kausf() -> Kausf {
    Kausf::new([0x5A; 32])
}

/// Two entries: PLMN 001/01 (octets 00 F1 10) with E-UTRAN 0x4000 and PLMN 262/02 (62 F2 20) with NG-RAN 0x0800.
const PLMN_LIST: [u8; 10] = [0x00, 0xF1, 0x10, 0x40, 0x00, 0x62, 0xF2, 0x20, 0x08, 0x00];

#[test]
fn sor_without_list_has_the_22_octets_of_figure_9_11_3_51_2() {
    // list type 1, list indication 0, no additional parameters: "HPLMN indication that no change is needed"
    let header = SorHeaderDl::new(false, ListType::PlmnList, false, false).unwrap();
    assert_eq!(header.octet(), 0x04);
    let mut ausf = SorAusf::new(kausf());
    let (c, ack) = SorDl::protect(&mut ausf, header, None).unwrap();
    assert!(ack.is_none());
    assert_eq!(c.counter, 1);
    let ie = c.to_ie(IEI).unwrap();
    // IEI, length 19 (octets 4 to 22), header, MAC (16), CounterSOR
    assert_eq!(ie.len(), 1 + 2 + 19);
    assert_eq!(&ie[..4], &[0x73, 0x00, 0x13, 0x04]);
    assert_eq!(&ie[4..20], c.mac.as_bytes());
    assert_eq!(&ie[20..22], &[0x00, 0x01]);
    assert_eq!(c.mac, sor_mac_iausf(&kausf(), &[0x04], 1, None));
    assert_eq!(SorDl::parse_ie(&ie, IEI).unwrap(), c);
    // no IEI (a V-type element)
    assert_eq!(SorDl::parse_ie(&c.to_ie(None).unwrap(), None).unwrap(), c);
}

#[test]
fn sor_with_a_plmn_list_is_protected_verified_and_acknowledged() {
    let header = SorHeaderDl::new(true, ListType::PlmnList, true, false).unwrap();
    assert_eq!(header.octet(), 0x0E);
    assert!(header.list_indication() && header.ack_requested() && !header.additional_parameters());
    let mut ausf = SorAusf::new(kausf());
    let (c, expected) = SorDl::protect(&mut ausf, header, Some(PLMN_LIST.to_vec())).unwrap();
    let expected = expected.expect("an acknowledgement was requested");
    assert_eq!(c.mac, sor_mac_iausf(&kausf(), &[0x0E], 1, Some(&PLMN_LIST)));
    assert_eq!(expected, sor_mac_iue(&kausf(), 1));

    // the wire form: the MAC covers the header and the octets beyond octet 22 as they are
    let ie = c.to_ie(IEI).unwrap();
    assert_eq!(ie.len(), 3 + 19 + PLMN_LIST.len());
    assert_eq!(&ie[22..], &PLMN_LIST);

    // the UE
    let parsed = SorDl::parse_ie(&ie, IEI).unwrap();
    let mut ue = SorUe::new(kausf());
    let ack_mac = parsed.verify(&mut ue).unwrap();
    assert_eq!(ue.stored_counter(), 1);
    let ack = SorUl::new(SorHeaderUl::new(true, false, false).unwrap(), ack_mac);
    let ack_ie = ack.to_ie(IEI).unwrap();
    assert_eq!(ack_ie.len(), 3 + 17); // the "minimum length of 20 octets" of figure 9.11.3.51.4
    assert_eq!(&ack_ie[..4], &[0x73, 0x00, 0x11, 0x03]);
    // the UDM
    let back = SorUl::parse_ie(&ack_ie, IEI).unwrap();
    assert!(back.header.sor_cmci() && !back.header.sor_snpn_si());
    assert!(back.matches(&expected));
    // a replay of the same container is not fresh
    assert!(matches!(parsed.verify(&mut ue), Err(Error::NotFresh(_))));
}

#[test]
fn sor_secured_packet_and_additional_parameters() {
    let mut ausf = SorAusf::new(kausf());
    // list type 0: the secured packet follows octet 22 as it is
    let h0 = SorHeaderDl::new(true, ListType::SecuredPacket, false, false).unwrap();
    let (c, _) = SorDl::protect(&mut ausf, h0, Some(vec![0xD1, 0x02, 0x03])).unwrap();
    assert_eq!(c.contents()[0], 0x02);
    assert_eq!(SorDl::parse_contents(&c.contents()).unwrap(), c);

    // list type 1 with additional parameters: length of the list, the list, then octet o (SI = 0, SSCMI = 1)
    let h1 = SorHeaderDl::new(true, ListType::PlmnList, false, true).unwrap();
    assert_eq!(h1.octet(), 0x16);
    let mut data = vec![PLMN_LIST.len() as u8];
    data.extend_from_slice(&PLMN_LIST);
    data.push(0x02);
    let (c, _) = SorDl::protect(&mut ausf, h1, Some(data.clone())).unwrap();
    assert_eq!(c.counter, 2);
    assert_eq!(
        SorDl::parse_contents(&c.contents()).unwrap().data,
        Some(data)
    );
    // without a list (list indication 0) octet o follows directly
    let h2 = SorHeaderDl::new(false, ListType::PlmnList, false, true).unwrap();
    SorDl::protect(&mut ausf, h2, Some(vec![0x00])).unwrap();
}

#[test]
fn inconsistent_sor_data_is_refused_before_a_counter_is_used() {
    let mut ausf = SorAusf::new(kausf());
    let plmn = |ind, ap| SorHeaderDl::new(ind, ListType::PlmnList, false, ap).unwrap();
    for (header, data) in [
        (plmn(true, false), None),                // a list is indicated but missing
        (plmn(true, false), Some(vec![0; 7])),    // not a multiple of 5
        (plmn(true, false), Some(vec![0; 85])),   // 17 entries
        (plmn(false, false), Some(vec![0; 5])),   // data without a list indication
        (plmn(true, true), Some(vec![10, 0, 0])), // list length longer than the data
        (plmn(true, true), Some(vec![5, 0, 0, 0, 0, 0])), // octet o missing
        (plmn(false, true), None),                // additional parameters missing
    ] {
        assert!(
            matches!(
                SorDl::protect(&mut ausf, header, data.clone()),
                Err(Error::Malformed(_))
            ),
            "{header:?} {data:?}"
        );
    }
    assert_eq!(
        ausf.next_counter(),
        Some(1),
        "no counter value was consumed"
    );
    // additional parameters need list type 1; SNPN-SI-LS support implies SNPN-SI support
    assert!(SorHeaderDl::new(false, ListType::SecuredPacket, false, true).is_err());
    assert!(SorHeaderUl::new(false, false, true).is_err());
    assert_eq!(SorHeaderUl::new(true, true, true).unwrap().octet(), 0x0F);
}

#[test]
fn a_changed_octet_or_a_spare_bit_is_handled_as_the_mac_says() {
    let header = SorHeaderDl::new(true, ListType::PlmnList, false, false).unwrap();
    let mut ausf = SorAusf::new(kausf());
    let (c, _) = SorDl::protect(&mut ausf, header, Some(PLMN_LIST.to_vec())).unwrap();
    // tampering with the list
    let mut t = c.clone();
    t.data.as_mut().unwrap()[3] ^= 1;
    assert!(matches!(
        t.verify(&mut SorUe::new(kausf())),
        Err(Error::ProtectionMacFailure(_))
    ));
    // another KAUSF
    assert!(c.verify(&mut SorUe::new(Kausf::new([1; 32]))).is_err());
    // a spare bit set by the sender is accepted and covered by the MAC (the raw octet is MACed)
    let spare = SorHeaderDl::from_octet(0x06 | 0x20).unwrap();
    let (s, _) =
        SorDl::protect(&mut SorAusf::new(kausf()), spare, Some(PLMN_LIST.to_vec())).unwrap();
    let parsed = SorDl::parse_contents(&s.contents()).unwrap();
    parsed.verify(&mut SorUe::new(kausf())).unwrap();
    // clearing the spare bit afterwards breaks the MAC
    let mut cleared = parsed.contents();
    cleared[0] &= !0x20;
    assert!(
        SorDl::parse_contents(&cleared)
            .unwrap()
            .verify(&mut SorUe::new(kausf()))
            .is_err()
    );
}

#[test]
fn malformed_sor_containers_are_errors() {
    let header = SorHeaderDl::new(false, ListType::PlmnList, false, false).unwrap();
    let (c, _) = SorDl::protect(&mut SorAusf::new(kausf()), header, None).unwrap();
    let ie = c.to_ie(IEI).unwrap();
    assert!(SorDl::parse_ie(&ie, Some(0x74)).is_err(), "wrong IEI");
    assert!(
        SorDl::parse_ie(&ie[..ie.len() - 1], IEI).is_err(),
        "truncated"
    );
    let mut longer = ie.clone();
    longer.push(0);
    assert!(
        SorDl::parse_ie(&longer, IEI).is_err(),
        "length field too small"
    );
    assert!(SorDl::parse_ie(&[], IEI).is_err());
    assert!(SorDl::parse_ie(&[0x73], IEI).is_err());
    // data type 1 where 0 is expected and the other way round
    let mut wrong = c.contents();
    wrong[0] |= 1;
    assert!(SorDl::parse_contents(&wrong).is_err());
    let ack = SorUl::new(
        SorHeaderUl::new(false, false, false).unwrap(),
        sor_mac_iue(&kausf(), 1),
    );
    let mut c2 = ack.contents();
    c2[0] &= !1;
    assert!(SorUl::parse_contents(&c2).is_err());
    assert!(SorUl::parse_contents(&ack.contents()[..16]).is_err());
    assert!(SorUl::parse_contents(&[ack.contents(), vec![0]].concat()).is_err());
}

#[test]
fn upu_data_sets_encode_parse_and_round_trip() {
    let sets = vec![
        DataSet {
            ty: 1,
            value: vec![0x21, 0x43],
        }, // routing indicator update data (digits 1234)
        DataSet {
            ty: 3,
            value: vec![0x05],
        }, // disaster roaming: DREI and DREIEPS
        DataSet {
            ty: 2,
            value: vec![0x01, 0x01, 0x01],
        }, // default configured NSSAI value part
    ];
    let list = encode_data_sets(&sets).unwrap();
    assert_eq!(
        list,
        [
            0x01, 0x00, 0x02, 0x21, 0x43, 0x03, 0x00, 0x01, 0x05, 0x02, 0x00, 0x03, 0x01, 0x01,
            0x01
        ]
    );
    assert_eq!(parse_data_sets(&list).unwrap(), sets);
    assert_eq!(parse_data_sets(&[]).unwrap(), vec![]);
    assert!(
        parse_data_sets(&list[..list.len() - 1]).is_err(),
        "value cut short"
    );
    assert!(parse_data_sets(&[0x01, 0x00]).is_err(), "length cut short");
    assert!(
        encode_data_sets(&[DataSet {
            ty: 16,
            value: vec![]
        }])
        .is_err()
    );
    assert!(
        encode_data_sets(&[DataSet {
            ty: 1,
            value: vec![0; 65536]
        }])
        .is_err()
    );
}

#[test]
fn upu_container_protect_verify_acknowledge() {
    let sets = vec![DataSet {
        ty: 1,
        value: vec![0x21, 0x43],
    }];
    let header = UpuHeaderDl::new(true, true);
    assert_eq!(header.octet(), 0x06);
    assert!(header.ack_requested() && header.reregistration());
    let mut ausf = UpuAusf::new(kausf());
    let (c, expected) = UpuDl::protect(&mut ausf, header, &sets).unwrap();
    let expected = expected.unwrap();
    assert_eq!(c.counter, 1);
    assert_eq!(c.mac, upu_mac_iausf(&kausf(), &c.list, 1));
    assert_eq!(expected, upu_mac_iue(&kausf(), 1));

    let ie = c.to_ie(IEI).unwrap();
    assert_eq!(&ie[..4], &[0x73, 0x00, 0x18, 0x06]); // 1 + 16 + 2 + 5 octets of contents
    assert_eq!(&ie[20..22], &[0x00, 0x01]);
    assert_eq!(&ie[22..], &[0x01, 0x00, 0x02, 0x21, 0x43]);
    let parsed = UpuDl::parse_ie(&ie, IEI).unwrap();
    assert_eq!(parsed.data_sets().unwrap(), sets);
    let mut ue = UpuUe::new(kausf());
    let mac = parsed.verify(&mut ue).unwrap();
    let ack = UpuUl {
        header_protection: false,
        mac,
    };
    let ack_ie = ack.to_ie(IEI).unwrap();
    assert_eq!(&ack_ie[..4], &[0x73, 0x00, 0x11, 0x01]);
    assert!(UpuUl::parse_ie(&ack_ie, IEI).unwrap().matches(&expected));
    assert!(matches!(parsed.verify(&mut ue), Err(Error::NotFresh(_))));
    // UHP is bit 2 of the UE-to-network header
    let uhp = UpuUl {
        header_protection: true,
        mac,
    };
    assert_eq!(uhp.contents()[0], 0x03);
    assert!(
        UpuUl::parse_contents(&uhp.contents())
            .unwrap()
            .header_protection
    );
}

#[test]
fn malformed_upu_containers_are_errors() {
    let (c, _) = UpuDl::protect(
        &mut UpuAusf::new(kausf()),
        UpuHeaderDl::new(false, false),
        &[DataSet {
            ty: 1,
            value: vec![1, 2],
        }],
    )
    .unwrap();
    let mut t = c.contents();
    t[0] |= 1; // data type 1 in a network-to-UE container
    assert!(UpuDl::parse_contents(&t).is_err());
    let mut t = c.contents();
    t.pop(); // the last data set is cut short
    assert!(UpuDl::parse_contents(&t).is_err());
    assert!(UpuDl::parse_contents(&c.contents()[..21]).is_err());
    assert!(UpuUl::parse_contents(&[0x00; 17]).is_err(), "data type 0");
    assert!(UpuUl::parse_contents(&[0x01; 16]).is_err());
    // an empty list is valid (header, MAC and counter only)
    let (e, _) = UpuDl::protect(
        &mut UpuAusf::new(kausf()),
        UpuHeaderDl::new(false, false),
        &[],
    )
    .unwrap();
    assert_eq!(UpuDl::parse_contents(&e.contents()).unwrap(), e);
}

#[test]
fn sor_plmn_list_and_additional_parameters_are_decoded_from_the_container() {
    use sec_5gs::sor_additional::{Cmci, CmciRule, SorAdditional};
    let mut ausf = SorAusf::new(kausf());
    let add = SorAdditional {
        store_cmci: true,
        cmci: Some(Cmci {
            rules: vec![CmciRule {
                timer: 0x21,
                criterion_type: 0xFF,
                criterion_value: vec![],
            }],
        }),
        ..SorAdditional::default()
    };
    let o = add.encode().unwrap();
    assert_eq!(o, [0x03, 0x00, 0x04, 0x00, 0x02, 0x21, 0xFF]);
    let mut data = vec![PLMN_LIST.len() as u8];
    data.extend_from_slice(&PLMN_LIST);
    data.extend_from_slice(&o);
    let h = SorHeaderDl::new(true, ListType::PlmnList, false, true).unwrap();
    let (c, _) = SorDl::protect(&mut ausf, h, Some(data)).unwrap();
    let c = SorDl::parse_contents(&c.contents()).unwrap();
    assert_eq!(c.additional().unwrap(), Some(add));
    assert_eq!(
        c.plmn_list().unwrap(),
        vec![
            ([0x00, 0xF1, 0x10], [0x40, 0x00]),
            ([0x62, 0xF2, 0x20], [0x08, 0x00])
        ]
    );
    // without a list indication octet o follows the MAC and counter directly
    let h = SorHeaderDl::new(false, ListType::PlmnList, false, true).unwrap();
    let (c, _) = SorDl::protect(&mut ausf, h, Some(vec![0x00])).unwrap();
    assert_eq!(c.additional().unwrap(), Some(SorAdditional::default()));
    assert_eq!(c.plmn_list(), None);
    // no additional parameters, no secured-packet list
    let h = SorHeaderDl::new(true, ListType::PlmnList, false, false).unwrap();
    let (c, _) = SorDl::protect(&mut ausf, h, Some(PLMN_LIST.to_vec())).unwrap();
    assert_eq!(c.additional().unwrap(), None);
    assert_eq!(c.plmn_list().unwrap().len(), 2);
    let h = SorHeaderDl::new(true, ListType::SecuredPacket, false, false).unwrap();
    let (c, _) = SorDl::protect(&mut ausf, h, Some(vec![1, 2, 3])).unwrap();
    assert_eq!(c.plmn_list(), None);
    // octet o announcing a field that is cut short: the container verifies (the MAC covers octets) but the fields do not parse
    let h = SorHeaderDl::new(false, ListType::PlmnList, false, true).unwrap();
    let (c, _) = SorDl::protect(&mut ausf, h, Some(vec![0x01, 0x00, 0x09])).unwrap();
    assert!(c.additional().is_err());
}
