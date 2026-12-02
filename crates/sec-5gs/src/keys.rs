//! Key types of the 5G key hierarchy (TS 33.501 clause 6.2) and the public values of 5G AKA.

use sec_core::{public_bytes, secret_newtype, sensitive_bytes};

pub use sec_eps::keys::{Ck, Ik};

secret_newtype!(
    Kausf,
    32,
    "KAUSF: the key held by the AUSF and the UE after primary authentication (TS 33.501 A.2; for EAP-AKA' the top 256 bits of EMSK)."
);
secret_newtype!(
    Kseaf,
    32,
    "KSEAF: the anchor key the AUSF gives the SEAF (A.6)."
);
secret_newtype!(
    Kamf,
    32,
    "KAMF: the key of the AMF and the UE (A.7, or KAMF' of A.13 / A.15 which the target AMF uses as its KAMF)."
);
secret_newtype!(
    Kgnb,
    32,
    "KgNB: the key of the gNB and the UE (A.9); also used as KeNB between the UE and an ng-eNB, or a KNG-RAN* taken into use."
);
secret_newtype!(
    Nh,
    32,
    "NH: the Next Hop parameter of the handover key chain (A.10)."
);
secret_newtype!(
    KngRanStar,
    32,
    "KNG-RAN*: the key derived for a handover target (A.11 for a gNB, A.12 for an ng-eNB); the target uses it as KgNB / KeNB."
);
secret_newtype!(
    Ksn,
    32,
    "KSN: the secondary node key for dual connectivity (A.16)."
);
secret_newtype!(
    Kn3iwf,
    32,
    "KN3IWF: the key of the N3IWF; it is the IKEv2 MSK of the untrusted non-3GPP access (A.9, access type 0x02)."
);
secret_newtype!(
    Ktngf,
    32,
    "KTNGF: the key of the TNGF for trusted non-3GPP access (A.9, access type 0x02)."
);
secret_newtype!(
    Ktwif,
    32,
    "KTWIF: the key of the TWIF for N5CW devices (A.9, access type 0x02, uplink NAS COUNT 0)."
);
secret_newtype!(
    Kwagf,
    32,
    "KWAGF: the key of the W-AGF for wireline access (A.9, access type 0x02; uplink NAS COUNT 0 for AUN3 devices)."
);
secret_newtype!(
    Ktipsec,
    32,
    "KTIPSec: the IKEv2 pre-shared key between UE and TNGF (A.22, usage 0x01)."
);
secret_newtype!(
    Ktnap,
    32,
    "KTNAP: the key of the trusted non-3GPP access point, the IEEE 802.11 PMK (A.22, usage 0x02)."
);
secret_newtype!(
    Kft,
    32,
    "KFT: the 802.11 fast-transition key for TNAP key refresh (A.22, usage 0x03)."
);
secret_newtype!(
    Kiab,
    32,
    "KIAB: the PSK of the F1 interface between IAB-node and IAB-donor (A.23)."
);
secret_newtype!(
    KasmeSrvcc,
    32,
    "KASME_SRVCC: the key for SRVCC from 5G to UTRAN CS (A.21); input of TS 33.401 A.12."
);

secret_newtype!(
    KnasEnc,
    16,
    "KNASenc: 5G NAS ciphering key (A.8, type distinguisher N-NAS-enc-alg 0x01)."
);
secret_newtype!(
    KnasInt,
    16,
    "KNASint: 5G NAS integrity key (A.8, N-NAS-int-alg 0x02)."
);
secret_newtype!(
    KrrcEnc,
    16,
    "KRRCenc: RRC ciphering key (A.8, N-RRC-enc-alg 0x03)."
);
secret_newtype!(
    KrrcInt,
    16,
    "KRRCint: RRC integrity key (A.8, N-RRC-int-alg 0x04)."
);
secret_newtype!(
    KupEnc,
    16,
    "KUPenc: user plane ciphering key (A.8, N-UP-enc-alg 0x05)."
);
secret_newtype!(
    KupInt,
    16,
    "KUPint: user plane integrity key (A.8, N-UP-int-alg 0x06)."
);

sensitive_bytes!(
    ResStar,
    16,
    "RES* or XRES*: the 5G AKA response bound to the serving network (A.4). `Debug` is redacted and equality is constant time, because the XRES* the AUSF holds would let anyone answer the challenge."
);
public_bytes!(
    HresStar,
    16,
    "HRES* or HXRES*: the hash of RES* / XRES* with RAND (A.5)."
);
public_bytes!(SorMacIausf, 16, "SoR-MAC-IAUSF (A.17).");
public_bytes!(SorMacIue, 16, "SoR-MAC-IUE / SoR-XMAC-IUE (A.18).");
public_bytes!(UpuMacIausf, 16, "UPU-MAC-IAUSF (A.19).");
public_bytes!(UpuMacIue, 16, "UPU-MAC-IUE / UPU-XMAC-IUE (A.20).");

/// A key of the trusted non-3GPP access hierarchy that A.22 accepts as input: KTNGF or KTWIF.
pub trait TrustedNon3gppKey {
    /// The 256-bit key.
    fn key_bytes(&self) -> &[u8; 32];
}
impl TrustedNon3gppKey for Ktngf {
    fn key_bytes(&self) -> &[u8; 32] {
        self.expose()
    }
}
impl TrustedNon3gppKey for Ktwif {
    fn key_bytes(&self) -> &[u8; 32] {
        self.expose()
    }
}
