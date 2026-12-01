//! Key types of the EPS key hierarchy (TS 33.401 clause 6.2). Each is its own type so one key cannot be passed for another;
//! all zeroize on drop, compare in constant time and print as `Name(****)`.

use sec_core::secret_newtype;

secret_newtype!(
    Kasme,
    32,
    "KASME: the 256-bit intermediate key shared by the UE and the MME (TS 33.401 A.2)."
);
secret_newtype!(
    Kenb,
    32,
    "KeNB: the 256-bit key shared by the UE and the eNB (TS 33.401 A.3, or a KeNB* taken into use)."
);
secret_newtype!(
    Nh,
    32,
    "NH: the 256-bit Next Hop parameter of the handover key chain (TS 33.401 A.4)."
);
secret_newtype!(
    KenbStar,
    32,
    "KeNB*: the key derived for a handover target (TS 33.401 A.5); the target uses it as its KeNB."
);
secret_newtype!(
    SKenb,
    32,
    "S-KeNB (also S-KgNB): the secondary node key for dual connectivity (TS 33.401 A.15)."
);
secret_newtype!(
    LwipPsk,
    32,
    "LWIP-PSK: the IKEv2 pre-shared key for LTE-WLAN integration over IPsec (TS 33.401 A.16)."
);
secret_newtype!(
    SKwt,
    32,
    "S-KWT: the WLAN termination key for LTE-WLAN aggregation (TS 33.401 A.18)."
);
secret_newtype!(
    IopsKn,
    32,
    "K_n: the IOPS subscriber key of local HSS number n (TS 33.401 A.17)."
);
secret_newtype!(
    NasToken,
    32,
    "NAS-token for inter-RAT idle mobility (TS 33.401 A.9); only its 16 least significant bits travel."
);

secret_newtype!(
    KnasEnc,
    16,
    "KNASenc: NAS ciphering key (TS 33.401 A.7, type distinguisher 0x01)."
);
secret_newtype!(KnasInt, 16, "KNASint: NAS integrity key (A.7, 0x02).");
secret_newtype!(KrrcEnc, 16, "KRRCenc: RRC ciphering key (A.7, 0x03).");
secret_newtype!(KrrcInt, 16, "KRRCint: RRC integrity key (A.7, 0x04).");
secret_newtype!(KupEnc, 16, "KUPenc: user plane ciphering key (A.7, 0x05).");
secret_newtype!(KupInt, 16, "KUPint: user plane integrity key (A.7, 0x06).");
secret_newtype!(
    Ck,
    16,
    "CK or a mapped CK' / CKSRVCC: a 128-bit cipher key for the UMTS/GSM side."
);
secret_newtype!(
    Ik,
    16,
    "IK or a mapped IK' / IKSRVCC: a 128-bit integrity key for the UMTS/GSM side."
);

impl NasToken {
    /// The truncated NAS-token: its 16 least significant bits (TS 33.401 clause 9.1.1), which fill the P-TMSI signature.
    pub fn truncated(&self) -> [u8; 2] {
        let b = self.expose();
        [b[30], b[31]]
    }
}
