//! TUAK, the example algorithm set of TS 35.231 built on `Keccak-f[1600]`.
//!
//! Every function fills a 1600-bit string `IN`, applies the permutation `Π` (once, or `iterations` times), and cuts the outputs
//! out of `OUT`:
//!
//! ```text
//! IN[0..255]    = TOPc (or TOP when deriving TOPc)         IN[256..263] = INSTANCE
//! IN[264..319]  = ALGONAME "TUAK1.0"                       IN[320..447] = RAND
//! IN[448..463]  = AMF   IN[464..511] = SQN  (zero for f2-f5, f5*)
//! IN[512..767]  = K (128-bit K: IN[640..767] = 0)
//! IN[768..772]  = 1     IN[1087] = 1   (the padding "1111" ‖ "1 0* 1"; the rate is 1088 bits, the capacity 512 bits)
//! ```
//!
//! The specification writes every field most significant bit first into `IN` *in reverse order* (for example
//! `IN[0..255] = TOPC[255]..TOPC[0]`), which makes each field a **byte-reversed** copy in the octet view of the state used by
//! Keccak implementations and by the test data (TS 35.233 clause 5.2): `state[0..32]` is TOPc reversed, `state[40..56]` is RAND
//! reversed, and so on. Outputs are read back the same way. The test data of TS 35.233 pins this down.
//!
//! The lengths of K, MAC, RES, CK and IK are fixed per deployment ([`TuakConfig`]); only the sizes of TS 33.102 §6.3.7 (K 128 bits,
//! MAC 64, CK/IK 128) may be used with 3GPP interfaces, which [`Tuak::into_aka`] enforces. The other sizes exist for conformance.

use sec_core::{Key128, Rand, secret_newtype};
use zeroize::Zeroizing;

use crate::{
    AkaAlgorithm, Amf, F2345, Res, Sqn,
    keccak::{STATE_BYTES, keccak_f1600},
};

secret_newtype!(
    Top,
    32,
    "TOP, the 256-bit operator variant configuration field of TUAK (TS 35.231 §5.3)."
);
secret_newtype!(
    Topc,
    32,
    "TOPc, derived from TOP and K (TS 35.231 §6.1); only TOPc is used by the functions."
);

/// ALGONAME: "TUAK1.0" in ASCII (TS 35.231 §5.3).
const ALGONAME: &[u8; 7] = b"TUAK1.0";

/// The fixed lengths (in octets) and the number of Keccak iterations of one TUAK deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TuakConfig {
    /// Length of K: 16 or 32.
    pub k_len: usize,
    /// Length of MAC-A and MAC-S: 8, 16 or 32.
    pub mac_len: usize,
    /// Length of RES: 4, 8, 16 or 32.
    pub res_len: usize,
    /// Length of CK: 16 or 32.
    pub ck_len: usize,
    /// Length of IK: 16 or 32.
    pub ik_len: usize,
    /// Number of applications of Π per function (≥ 1; TS 35.231 §7.2 "extra applications").
    pub iterations: u32,
}

impl TuakConfig {
    /// The sizes usable in 3GPP systems: K 128 bits, MAC 64, RES 64, CK and IK 128, one iteration.
    pub const AKA: TuakConfig = TuakConfig {
        k_len: 16,
        mac_len: 8,
        res_len: 8,
        ck_len: 16,
        ik_len: 16,
        iterations: 1,
    };

    fn validate(&self) -> Result<(), sec_core::Error> {
        let bad = |m| Err(sec_core::Error::InvalidParameter(m));
        if ![16, 32].contains(&self.k_len) {
            return bad("TUAK K length must be 16 or 32 octets");
        }
        if ![8, 16, 32].contains(&self.mac_len) {
            return bad("TUAK MAC length must be 8, 16 or 32 octets");
        }
        if ![4, 8, 16, 32].contains(&self.res_len) {
            return bad("TUAK RES length must be 4, 8, 16 or 32 octets");
        }
        if ![16, 32].contains(&self.ck_len) || ![16, 32].contains(&self.ik_len) {
            return bad("TUAK CK and IK length must be 16 or 32 octets");
        }
        if self.iterations == 0 {
            return bad("TUAK needs at least one Keccak iteration");
        }
        Ok(())
    }
}

/// The 3-bit length code of INSTANCE[2..4] for MAC and RES lengths (TS 35.231 §6.2, §6.4).
fn len_code(octets: usize) -> u8 {
    match octets {
        4 => 0b000,
        8 => 0b001,
        16 => 0b010,
        _ => 0b100, // 32
    }
}

/// Which function the 1600-bit input is built for (INSTANCE[0..1]).
#[derive(Clone, Copy)]
enum Func {
    Topc,
    F1,
    F1Star,
    F2345,
    F5Star,
}

/// One TUAK instance: key, TOPc and configuration. The key and TOPc are wiped on drop.
pub struct Tuak {
    k: Zeroizing<Vec<u8>>,
    topc: Topc,
    cfg: TuakConfig,
}

impl core::fmt::Debug for Tuak {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Tuak({:?}, ****)", self.cfg)
    }
}

/// The outputs of f2, f3, f4 and f5 at the configured lengths. `Debug` prints nothing of the values.
pub struct TuakF2345 {
    /// f2: RES.
    pub res: Zeroizing<Vec<u8>>,
    /// f3: CK.
    pub ck: Zeroizing<Vec<u8>>,
    /// f4: IK.
    pub ik: Zeroizing<Vec<u8>>,
    /// f5: AK.
    pub ak: [u8; 6],
}

impl core::fmt::Debug for TuakF2345 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TuakF2345(****)")
    }
}

/// Builds `IN` in octet-view order and applies Π.
fn run(
    cfg: &TuakConfig,
    func: Func,
    first_block: &[u8; 32],
    k: &[u8],
    rand: Option<&Rand>,
    amf: Option<&Amf>,
    sqn: Option<&Sqn>,
) -> Zeroizing<[u8; STATE_BYTES]> {
    let k256 = u8::from(cfg.k_len == 32);
    let instance = match func {
        Func::Topc => k256,
        Func::F1 => (len_code(cfg.mac_len) << 3) | k256,
        Func::F1Star => 0x80 | (len_code(cfg.mac_len) << 3) | k256,
        Func::F2345 => {
            0x40 | (len_code(cfg.res_len) << 3)
                | (u8::from(cfg.ck_len == 32) << 2)
                | (u8::from(cfg.ik_len == 32) << 1)
                | k256
        }
        Func::F5Star => 0xC0 | k256,
    };
    let mut st = Zeroizing::new([0u8; STATE_BYTES]);
    let put = |st: &mut [u8; STATE_BYTES], off: usize, bytes: &[u8]| {
        for (i, b) in bytes.iter().rev().enumerate() {
            st[off + i] = *b;
        }
    };
    put(&mut st, 0, first_block);
    st[32] = instance;
    put(&mut st, 33, ALGONAME);
    if let Some(r) = rand {
        put(&mut st, 40, r.as_bytes());
    }
    if let Some(a) = amf {
        put(&mut st, 56, a);
    }
    if let Some(s) = sqn {
        put(&mut st, 58, s);
    }
    put(&mut st, 64, k);
    st[96] = 0x1F; // IN[768..772] = 1
    st[135] = 0x80; // IN[1087] = 1
    keccak_f1600(&mut st, cfg.iterations);
    st
}

/// `len` octets starting at `off` of the output state, byte-reversed (`X[0] .. X[n] = OUT[off+n] .. OUT[off]`).
fn out(st: &[u8; STATE_BYTES], off: usize, len: usize) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(st[off..off + len].iter().rev().copied().collect())
}

/// Derives TOPc from TOP and K (TS 35.231 §6.1). The specification recommends doing this off the UICC.
pub fn derive_topc(k: &[u8], top: &Top, iterations: u32) -> Result<Topc, sec_core::Error> {
    if ![16, 32].contains(&k.len()) {
        return Err(sec_core::Error::InvalidParameter(
            "TUAK K length must be 16 or 32 octets",
        ));
    }
    if iterations == 0 {
        return Err(sec_core::Error::InvalidParameter(
            "TUAK needs at least one Keccak iteration",
        ));
    }
    let cfg = TuakConfig {
        k_len: k.len(),
        iterations,
        ..TuakConfig::AKA
    };
    let st = run(&cfg, Func::Topc, top.expose(), k, None, None, None);
    let o = out(&st, 0, 32);
    Ok(Topc::new(o.as_slice().try_into().expect("32 octets")))
}

impl Tuak {
    /// Binds K and TOPc with the given configuration.
    pub fn new(k: &[u8], topc: &Topc, cfg: TuakConfig) -> Result<Self, sec_core::Error> {
        cfg.validate()?;
        if k.len() != cfg.k_len {
            return Err(sec_core::Error::Length {
                what: "TUAK K",
                expected: cfg.k_len,
                got: k.len(),
            });
        }
        Ok(Self {
            k: Zeroizing::new(k.to_vec()),
            topc: topc.clone(),
            cfg,
        })
    }

    /// Binds K and TOP (derives TOPc first).
    pub fn from_top(k: &[u8], top: &Top, cfg: TuakConfig) -> Result<Self, sec_core::Error> {
        cfg.validate()?;
        let topc = derive_topc(k, top, cfg.iterations)?;
        Self::new(k, &topc, cfg)
    }

    /// The TOPc in use.
    pub fn topc(&self) -> &Topc {
        &self.topc
    }

    /// The configuration.
    pub fn config(&self) -> &TuakConfig {
        &self.cfg
    }

    /// f1: MAC-A at the configured length.
    pub fn f1(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> Vec<u8> {
        let st = run(
            &self.cfg,
            Func::F1,
            self.topc.expose(),
            &self.k,
            Some(rand),
            Some(amf),
            Some(sqn),
        );
        out(&st, 0, self.cfg.mac_len).to_vec()
    }

    /// f1*: MAC-S at the configured length; `sqn` is SQNMS.
    pub fn f1_star(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> Vec<u8> {
        let st = run(
            &self.cfg,
            Func::F1Star,
            self.topc.expose(),
            &self.k,
            Some(rand),
            Some(amf),
            Some(sqn),
        );
        out(&st, 0, self.cfg.mac_len).to_vec()
    }

    /// f2, f3, f4 and f5 at the configured lengths.
    pub fn f2345(&self, rand: &Rand) -> TuakF2345 {
        let st = run(
            &self.cfg,
            Func::F2345,
            self.topc.expose(),
            &self.k,
            Some(rand),
            None,
            None,
        );
        TuakF2345 {
            res: out(&st, 0, self.cfg.res_len),
            ck: out(&st, 32, self.cfg.ck_len),
            ik: out(&st, 64, self.cfg.ik_len),
            ak: out(&st, 96, 6).as_slice().try_into().expect("6 octets"),
        }
    }

    /// f5*: the resynchronisation anonymity key.
    pub fn f5_star(&self, rand: &Rand) -> [u8; 6] {
        let st = run(
            &self.cfg,
            Func::F5Star,
            self.topc.expose(),
            &self.k,
            Some(rand),
            None,
            None,
        );
        out(&st, 96, 6).as_slice().try_into().expect("6 octets")
    }

    /// Restricts the instance to the sizes of TS 33.102 §6.3.7 (K 128 bits, MAC 64, RES 32/64/128, CK and IK 128) so that it
    /// can be used as an [`AkaAlgorithm`].
    pub fn into_aka(self) -> Result<AkaTuak, sec_core::Error> {
        let c = &self.cfg;
        if c.k_len != 16
            || c.mac_len != 8
            || c.ck_len != 16
            || c.ik_len != 16
            || !(4..=16).contains(&c.res_len)
        {
            return Err(sec_core::Error::InvalidParameter(
                "TUAK sizes outside TS 33.102 §6.3.7 (K 128 bits, MAC 64, RES 32..128, CK/IK 128) are not allowed in 3GPP systems",
            ));
        }
        Ok(AkaTuak(self))
    }
}

/// A [`Tuak`] whose configuration satisfies TS 33.102 §6.3.7, usable wherever an [`AkaAlgorithm`] is expected.
#[derive(Debug)]
pub struct AkaTuak(Tuak);

impl AkaTuak {
    /// The underlying instance.
    pub fn inner(&self) -> &Tuak {
        &self.0
    }
}

impl AkaAlgorithm for AkaTuak {
    fn f1(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> [u8; 8] {
        self.0
            .f1(rand, sqn, amf)
            .as_slice()
            .try_into()
            .expect("8 octets")
    }
    fn f1_star(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> [u8; 8] {
        self.0
            .f1_star(rand, sqn, amf)
            .as_slice()
            .try_into()
            .expect("8 octets")
    }
    fn f2345(&self, rand: &Rand) -> F2345 {
        let o = self.0.f2345(rand);
        F2345 {
            res: Res::new(&o.res).expect("4..=16 octets"),
            ck: Key128::from_slice(&o.ck, "CK").expect("16 octets"),
            ik: Key128::from_slice(&o.ik, "IK").expect("16 octets"),
            ak: o.ak,
        }
    }
    fn f5_star(&self, rand: &Rand) -> [u8; 6] {
        self.0.f5_star(rand)
    }
}
