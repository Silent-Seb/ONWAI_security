//! MILENAGE, the example algorithm set of TS 35.206 (kernel: AES-128, "Rijndael with 128-bit key and block").
//!
//! ```text
//! OPc   = OP ⊕ E[OP]K
//! TEMP  = E[RAND ⊕ OPc]K
//! IN1   = SQN ‖ AMF ‖ SQN ‖ AMF
//! OUT1  = E[TEMP ⊕ rot(IN1 ⊕ OPc, r1) ⊕ c1]K ⊕ OPc
//! OUTi  = E[rot(TEMP ⊕ OPc, ri) ⊕ ci]K ⊕ OPc                       (i = 2..5)
//! r1..r5 = 64, 0, 32, 64, 96 bits;  c1 = 0, c2..c5 = 1, 2, 4, 8 (the last octet)
//!
//! f1  = MAC-A = OUT1[0..64]      f1* = MAC-S = OUT1[64..128]
//! f2  = RES   = OUT2[64..128]    f5  = AK    = OUT2[0..48]
//! f3  = CK    = OUT3             f4  = IK    = OUT4              f5* = AK = OUT5[0..48]
//! ```
//!
//! `rot(x, r)` rotates the 128-bit value `r` bit positions towards the most significant bit; every `r` here is a multiple
//! of 8, so it is a rotation of octets. Bit 0 of the specification is the most significant bit of the first octet.

use aes::{
    Aes128,
    cipher::{Block, BlockCipherEncrypt, KeyInit},
};
use sec_core::{Key128, Rand, hex, secret_newtype};
use zeroize::Zeroize;

use crate::{Amf, Sqn};

secret_newtype!(
    Opc,
    16,
    "OPc, the operator variant configuration field OP combined with the subscriber key K (TS 35.206 §4.1)."
);

/// `OPc = OP ⊕ E[OP]K` (TS 35.206 §4.1). The specification recommends computing it off the USIM and storing only OPc.
pub fn derive_opc(k: &Key128, op: &Key128) -> Opc {
    let cipher = Aes128::new(k.expose().into());
    let mut out = encrypt(&cipher, op.expose());
    xor_in_place(&mut out, op.expose());
    let opc = Opc::new(out);
    out.zeroize();
    opc
}

/// The output of f2, f3, f4 and f5, which share their inputs and are computed together (as in the specification's example code).
/// `Debug` prints nothing of the values.
pub struct F2345 {
    /// f2: the 64-bit response RES.
    pub res: [u8; 8],
    /// f3: the 128-bit confidentiality key CK.
    pub ck: Key128,
    /// f4: the 128-bit integrity key IK.
    pub ik: Key128,
    /// f5: the 48-bit anonymity key AK.
    pub ak: [u8; 6],
}

impl core::fmt::Debug for F2345 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("F2345(****)")
    }
}

/// All intermediate values of one MILENAGE run, for the verification tools (`--explain`). They are key material: do not log them.
#[derive(Clone, PartialEq, Eq)]
pub struct Trace {
    /// `TEMP = E[RAND ⊕ OPc]K`.
    pub temp: [u8; 16],
    /// `IN1 = SQN ‖ AMF ‖ SQN ‖ AMF`.
    pub in1: [u8; 16],
    /// `OUT1 … OUT5`.
    pub out: [[u8; 16]; 5],
}

impl core::fmt::Debug for Trace {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Trace(****)")
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        self.temp.zeroize();
        self.in1.zeroize();
        self.out.iter_mut().for_each(|o| o.zeroize());
    }
}

impl Trace {
    /// Lower-case hex of `TEMP`, `IN1` and `OUT1..OUT5` as `(name, hex)` pairs.
    pub fn named_hex(&self) -> Vec<(&'static str, String)> {
        let names = ["OUT1", "OUT2", "OUT3", "OUT4", "OUT5"];
        let mut v = vec![
            ("TEMP", hex::encode(&self.temp)),
            ("IN1", hex::encode(&self.in1)),
        ];
        v.extend(
            names
                .iter()
                .zip(&self.out)
                .map(|(n, o)| (*n, hex::encode(o))),
        );
        v
    }
}

/// MILENAGE bound to one subscriber key K and one OPc. The AES key schedule is computed once; everything is wiped on drop.
pub struct Milenage {
    cipher: Aes128,
    opc: Opc,
}

impl core::fmt::Debug for Milenage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Milenage(****)")
    }
}

/// Rotation amounts in octets (r1..r5 = 64, 0, 32, 64, 96 bits) and the last octet of c1..c5 (TS 35.206 §4.1).
const ROT_OCTETS: [usize; 5] = [8, 0, 4, 8, 12];
const C_LAST: [u8; 5] = [0, 1, 2, 4, 8];

impl Milenage {
    /// Binds the key K and OPc.
    pub fn new(k: &Key128, opc: &Opc) -> Self {
        Self {
            cipher: Aes128::new(k.expose().into()),
            opc: opc.clone(),
        }
    }

    /// Binds K and OP (derives OPc first).
    pub fn from_op(k: &Key128, op: &Key128) -> Self {
        Self::new(k, &derive_opc(k, op))
    }

    /// The OPc in use.
    pub fn opc(&self) -> &Opc {
        &self.opc
    }

    fn temp(&self, rand: &Rand) -> [u8; 16] {
        let mut x = *rand.as_bytes();
        xor_in_place(&mut x, self.opc.expose());
        encrypt(&self.cipher, &x)
    }

    /// `OUTi = E[rot(TEMP ⊕ OPc, ri) ⊕ ci]K ⊕ OPc` for i = 2..5 (`idx` = i - 1).
    fn out_n(&self, temp: &[u8; 16], idx: usize) -> [u8; 16] {
        let mut x = *temp;
        xor_in_place(&mut x, self.opc.expose());
        x.rotate_left(ROT_OCTETS[idx]);
        x[15] ^= C_LAST[idx];
        let mut out = encrypt(&self.cipher, &x);
        xor_in_place(&mut out, self.opc.expose());
        x.zeroize();
        out
    }

    fn out1(&self, temp: &[u8; 16], sqn: &Sqn, amf: &Amf) -> ([u8; 16], [u8; 16]) {
        let mut in1 = [0u8; 16];
        in1[0..6].copy_from_slice(sqn);
        in1[6..8].copy_from_slice(amf);
        in1[8..14].copy_from_slice(sqn);
        in1[14..16].copy_from_slice(amf);
        let mut x = in1;
        xor_in_place(&mut x, self.opc.expose());
        x.rotate_left(ROT_OCTETS[0]);
        xor_in_place(&mut x, temp); // ⊕ TEMP; c1 = 0
        let mut out = encrypt(&self.cipher, &x);
        xor_in_place(&mut out, self.opc.expose());
        x.zeroize();
        (out, in1)
    }

    /// f1: the network authentication code MAC-A (8 octets).
    pub fn f1(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> [u8; 8] {
        let mut temp = self.temp(rand);
        let (mut out1, _) = self.out1(&temp, sqn, amf);
        let mac = first::<8>(&out1[..8]);
        temp.zeroize();
        out1.zeroize();
        mac
    }

    /// f1*: the resynchronisation authentication code MAC-S (8 octets); `sqn` is SQNMS.
    pub fn f1_star(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> [u8; 8] {
        let mut temp = self.temp(rand);
        let (mut out1, _) = self.out1(&temp, sqn, amf);
        let mac = first::<8>(&out1[8..]);
        temp.zeroize();
        out1.zeroize();
        mac
    }

    /// f2, f3, f4 and f5 together: RES, CK, IK and AK.
    pub fn f2345(&self, rand: &Rand) -> F2345 {
        let mut temp = self.temp(rand);
        let mut o2 = self.out_n(&temp, 1);
        let mut o3 = self.out_n(&temp, 2);
        let mut o4 = self.out_n(&temp, 3);
        let r = F2345 {
            res: first::<8>(&o2[8..]),
            ck: Key128::new(o3),
            ik: Key128::new(o4),
            ak: first::<6>(&o2[..6]),
        };
        temp.zeroize();
        o2.zeroize();
        o3.zeroize();
        o4.zeroize();
        r
    }

    /// f5*: the anonymity key AK used in resynchronisation (6 octets).
    pub fn f5_star(&self, rand: &Rand) -> [u8; 6] {
        let mut temp = self.temp(rand);
        let mut o5 = self.out_n(&temp, 4);
        let ak = first::<6>(&o5[..6]);
        temp.zeroize();
        o5.zeroize();
        ak
    }

    /// Every intermediate value of f1..f5* for one RAND/SQN/AMF (verification tools only).
    pub fn trace(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> Trace {
        let temp = self.temp(rand);
        let (out1, in1) = self.out1(&temp, sqn, amf);
        let out = [
            out1,
            self.out_n(&temp, 1),
            self.out_n(&temp, 2),
            self.out_n(&temp, 3),
            self.out_n(&temp, 4),
        ];
        Trace { temp, in1, out }
    }
}

fn encrypt(cipher: &Aes128, x: &[u8; 16]) -> [u8; 16] {
    let mut block = Block::<Aes128>::from(*x);
    cipher.encrypt_block(&mut block);
    block.into()
}

fn xor_in_place(a: &mut [u8; 16], b: &[u8; 16]) {
    a.iter_mut().zip(b).for_each(|(x, y)| *x ^= y);
}

fn first<const N: usize>(s: &[u8]) -> [u8; N] {
    core::array::from_fn(|i| s[i])
}
