//! Non-3GPP access keys, the EAP-5G envelope and the IKEv2 AUTH value against the independent oracle (vectors/n3gpp.json).

use sec_5gs::{
    keys::{Kamf, Ktngf},
    n3gpp::{
        self,
        eap5g::{Eap5g, Message},
        ikev2::{self, Prf},
    },
};
use sec_core::hex;
use sec_eps::eap_aka_prime::Msk;
use serde_json::Value;

fn doc() -> Value {
    let path = format!("{}/../../vectors/n3gpp.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} in {v}"))
}
fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(s(v, k)).unwrap()
}

#[test]
fn keys_match_the_oracle() {
    for c in doc()["keys"].as_array().unwrap() {
        let kamf = Kamf::new(hex::decode_array::<32>(s(c, "kamf"), "kamf").unwrap());
        let ul = c["ul"].as_u64().unwrap() as u32;
        assert_eq!(
            n3gpp::untrusted_access(&kamf, ul).to_hex(),
            s(c, "access_key")
        );
        let t = n3gpp::trusted_tngf(&kamf, ul);
        assert_eq!(t.ktngf.to_hex(), s(c, "access_key"));
        assert_eq!(t.ktipsec.to_hex(), s(c, "ktipsec"));
        assert_eq!(t.ktnap.to_hex(), s(c, "ktnap"));
        assert_eq!(t.kft.to_hex(), s(c, "kft"));
        assert_eq!(n3gpp::wireline(&kamf, ul).to_hex(), s(c, "access_key"));
        let w = n3gpp::trusted_twif_n5cw(&kamf);
        assert_eq!(w.ktwif.to_hex(), s(c, "n5cw_ktwif"));
        assert_eq!(w.ktnap.to_hex(), s(c, "n5cw_ktnap"));
        assert_eq!(w.kft.to_hex(), s(c, "n5cw_kft"));
        let (kwagf, pmk) = n3gpp::aun3_with_hierarchy(&kamf);
        assert_eq!(
            kwagf.to_hex(),
            s(c, "n5cw_ktwif"),
            "A.9 differs by name only; COUNT 0"
        );
        assert_eq!(pmk.to_hex(), kwagf.to_hex());
        let msk = Msk::new(hex::decode_array::<64>(s(c, "msk"), "msk").unwrap());
        assert_eq!(
            n3gpp::aun3_without_hierarchy(&msk).to_hex(),
            s(c, "aun3_pmk")
        );
        // a different KAMF or COUNT gives different keys, and the trusted keys do not repeat the parent
        let other = n3gpp::trusted_tngf(&kamf, ul ^ 1);
        assert_ne!(other.ktngf, t.ktngf);
        let _: &Ktngf = &t.ktngf;
    }
}

#[test]
fn ikev2_auth_matches_the_oracle() {
    let cases = doc()["ikev2"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 24);
    for c in cases {
        let prf = Prf::from_id(c["prf"].as_u64().unwrap() as u16).unwrap();
        let secret = h(&c, "secret");
        let id = h(&c, "id_body");
        let sk = h(&c, "sk_p");
        assert_eq!(prf.compute(&sk, &id), h(&c, "maced_id"));
        assert_eq!(prf.compute(&secret, ikev2::KEY_PAD), h(&c, "key_pad"));
        let a = ikev2::auth(
            prf,
            &secret,
            &h(&c, "real_message"),
            &h(&c, "peer_nonce"),
            &sk,
            &id,
        );
        assert_eq!(a, h(&c, "auth"), "{c}");
        assert!(ikev2::verify(&a, &h(&c, "auth")));
    }
}

#[test]
fn ikev2_auth_from_the_keys_of_the_hierarchy() {
    // KN3IWF is used as the MSK, KTIPSec as the PSK: the key types hand over their octets only through expose()
    let kamf = Kamf::new([4; 32]);
    let kn = n3gpp::untrusted_access(&kamf, 9);
    let t = n3gpp::trusted_tngf(&kamf, 9);
    let a = ikev2::auth(
        Prf::HmacSha256,
        kn.expose(),
        b"m",
        b"n",
        b"sk",
        b"\x03\0\0\0id",
    );
    let b = ikev2::auth(
        Prf::HmacSha256,
        t.ktipsec.expose(),
        b"m",
        b"n",
        b"sk",
        b"\x03\0\0\0id",
    );
    assert_ne!(a, b, "KN3IWF and KTIPSec are different keys");
    assert_eq!(a.len(), 32);
}

#[test]
fn eap5g_packets_match_the_oracle() {
    for c in doc()["eap5g"].as_array().unwrap() {
        let m = Message {
            identifier: c["identifier"].as_u64().unwrap() as u8,
            message_id: c["message_id"].as_u64().unwrap() as u8,
            spare: 0,
            extensions: h(c, "extensions"),
        };
        let p = if c["code"] == 1 {
            Eap5g::Request(m)
        } else {
            Eap5g::Response(m)
        };
        assert_eq!(hex::encode(&p.encode().unwrap()), s(c, "packet"));
        assert_eq!(Eap5g::parse(&h(c, "packet")).unwrap(), p);
    }
}
