//! `onwai-sec cipher` and `onwai-sec mac`: the 128-EEA/NEA and 128-EIA/NIA algorithms (TS 33.401 Annex B, TS 33.501 Annex D).

use clap::{Args, ValueEnum};
use sec_ciphers::{
    CipherAlg, Direction, IntegrityAlg, Params, cipher, keystream, mac, sage, verify_mac,
};
use sec_core::{Key128, hex};

use crate::out::Report;

/// Transmission direction.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Dir {
    /// Uplink, DIRECTION = 0 (also `0`).
    #[value(alias = "ul", alias = "0")]
    Uplink,
    /// Downlink, DIRECTION = 1 (also `1`).
    #[value(alias = "dl", alias = "1")]
    Downlink,
}

impl From<Dir> for Direction {
    fn from(d: Dir) -> Self {
        match d {
            Dir::Uplink => Self::Uplink,
            Dir::Downlink => Self::Downlink,
        }
    }
}

/// The inputs common to both commands.
#[derive(Debug, Args)]
pub struct Common {
    /// Algorithm: 0-3, or eea0..3 / nea0..3 / eia0..3 / nia0..3 (4G and 5G names are the same algorithms).
    #[arg(long)]
    alg: String,
    /// 128-bit key: KNASenc / KRRCenc / KUPenc for ciphering, KNASint / KRRCint / KUPint for integrity. 16 octets hex.
    #[arg(long)]
    key: String,
    /// 32-bit COUNT, decimal or 0x-prefixed hex.
    #[arg(long)]
    count: String,
    /// 5-bit BEARER identity (0..=31).
    #[arg(long)]
    bearer: u8,
    /// DIRECTION: ul / 0 or dl / 1.
    #[arg(long, value_enum)]
    dir: Dir,
    /// Length in bits (default: all bits of the data). The unused low bits of the last octet are ignored.
    #[arg(long)]
    bits: Option<usize>,
}

/// Ciphers or deciphers hex data (the same operation): prints the result and, with `--explain`, the first counter block and the keystream.
#[derive(Debug, Args)]
pub struct CipherArgs {
    #[command(flatten)]
    common: Common,
    /// Plaintext or ciphertext, hex.
    #[arg(long)]
    data: String,
}

/// Computes the 32-bit MAC-I / NAS-MAC of hex data. With `--expect` it also checks a received MAC (exit code 1 on mismatch).
#[derive(Debug, Args)]
pub struct MacArgs {
    #[command(flatten)]
    common: Common,
    /// The message, hex.
    #[arg(long)]
    data: String,
    /// A received MAC to check, 4 octets hex.
    #[arg(long)]
    expect: Option<String>,
}

struct Parsed {
    key: Key128,
    params: Params,
    data: Vec<u8>,
    bits: usize,
}

pub(crate) fn parse_count(text: &str) -> Result<u32, String> {
    let t = text.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16),
        None => t.parse::<u32>(),
    }
    .map_err(|e| format!("--count: {e} (decimal or 0x-prefixed hex, at most 32 bits)"))
}

fn parse(c: &Common, data: &str) -> Result<Parsed, String> {
    let key = Key128::from_hex(&c.key, "KEY").map_err(|e| format!("--key: {e}"))?;
    let params = Params::new(parse_count(&c.count)?, c.bearer, c.dir.into())
        .map_err(|e| format!("--bearer: {e}"))?;
    let data = hex::decode(data).map_err(|e| format!("--data: {e}"))?;
    let bits = c.bits.unwrap_or(data.len() * 8);
    if bits.div_ceil(8) != data.len() {
        return Err(format!(
            "--bits {bits} needs {} octets of data, --data has {}",
            bits.div_ceil(8),
            data.len()
        ));
    }
    Ok(Parsed {
        key,
        params,
        data,
        bits,
    })
}

fn common_fields(r: &mut Report, p: &Parsed) {
    r.field("COUNT", hex::encode(&p.params.count.to_be_bytes()));
    r.field("BEARER", p.params.bearer.to_string());
    r.field("DIRECTION", p.params.direction.bit().to_string());
    r.field("LENGTH", format!("{} bits", p.bits));
}

/// The SNOW 3G key words and initialisation variable, as the specification names them.
fn explain_snow3g(r: &mut Report, key: &Key128, iv: [u32; 4], clause: &str) {
    let k = sage::snow3g_key_words(key);
    // like the KDF's `--explain`, this shows the key material the user supplied: they asked for the intermediate values
    r.field(
        format!("SNOW 3G K0 K1 K2 K3 ({clause}: K3 = first 4 octets)"),
        k.iter()
            .map(|w| format!("{w:08x}"))
            .collect::<Vec<_>>()
            .join(" "),
    );
    r.field(
        format!("SNOW 3G IV0 IV1 IV2 IV3 ({clause})"),
        iv.iter()
            .map(|w| format!("{w:08x}"))
            .collect::<Vec<_>>()
            .join(" "),
    );
}

pub fn run_cipher(a: &CipherArgs, explain: bool) -> Result<Report, String> {
    let alg = CipherAlg::parse(&a.common.alg)
        .ok_or_else(|| format!("--alg {:?}: expected 0-3, eea0..3 or nea0..3", a.common.alg))?;
    let p = parse(&a.common, &a.data)?;
    let mut out = p.data.clone();
    cipher(alg, &p.key, &p.params, &mut out, p.bits).map_err(|e| e.to_string())?;
    let mut r = Report::new(format!("Ciphering {alg} (TS 33.401 B.1 / TS 33.501 D.2)"));
    common_fields(&mut r, &p);
    r.field("input", hex::encode(&p.data));
    r.field("output", hex::encode(&out));
    if explain {
        if alg == CipherAlg::Aes {
            // T1 = COUNT ‖ BEARER ‖ DIRECTION ‖ 0^26 ‖ 0^64 (B.1.3)
            let mut t1 = p.params.header().to_vec();
            t1.extend_from_slice(&[0; 8]);
            r.field("counter block T1", hex::encode(&t1));
        }
        match alg {
            CipherAlg::Snow3g => {
                explain_snow3g(&mut r, &p.key, sage::uea2_iv(&p.params), "UEA2 3.4")
            }
            CipherAlg::Zuc => {
                r.field("ZUC IV (EEA3 3.3)", hex::encode(&sage::eea3_iv(&p.params)));
            }
            _ => {}
        }
        let ks = keystream(alg, &p.key, &p.params, p.bits).map_err(|e| e.to_string())?;
        r.field("KEYSTREAM", hex::encode(&ks));
    }
    Ok(r)
}

pub fn run_mac(a: &MacArgs, explain: bool) -> Result<Report, String> {
    let alg = IntegrityAlg::parse(&a.common.alg)
        .ok_or_else(|| format!("--alg {:?}: expected 0-3, eia0..3 or nia0..3", a.common.alg))?;
    let p = parse(&a.common, &a.data)?;
    let m = mac(alg, &p.key, &p.params, &p.data, p.bits).map_err(|e| e.to_string())?;
    let mut r = Report::new(format!("Integrity {alg} (TS 33.401 B.2 / TS 33.501 D.3)"));
    common_fields(&mut r, &p);
    r.field("MAC", hex::encode(&m));
    if explain && alg == IntegrityAlg::Aes {
        // M = COUNT ‖ BEARER ‖ DIRECTION ‖ 0^26 ‖ MESSAGE, Mlen = LENGTH + 64 (B.2.3)
        let mut input = p.params.header().to_vec();
        input.extend_from_slice(&p.data);
        if !p.bits.is_multiple_of(8) {
            let last = input.len() - 1;
            input[last] &= 0xFF << (8 - p.bits % 8);
        }
        r.field("CMAC input M", hex::encode(&input));
        r.field("Mlen", format!("{} bits", p.bits + 64));
    }
    if explain {
        match alg {
            IntegrityAlg::Snow3g => {
                // UIA2 with COUNT-I = COUNT and FRESH = BEARER || 0^27 (TS 33.401 B.2.2)
                let fresh = u32::from(p.params.bearer) << 27;
                r.field("FRESH", hex::encode(&fresh.to_be_bytes()));
                let iv = sage::uia2_iv(p.params.count, fresh, p.params.direction);
                explain_snow3g(&mut r, &p.key, iv, "UIA2 4.4");
                let z = sage::snow3g_keystream(sage::snow3g_key_words(&p.key), iv, 5);
                r.field("z1 z2 (P)", format!("{:08x} {:08x}", z[0], z[1]));
                r.field("z3 z4 (Q)", format!("{:08x} {:08x}", z[2], z[3]));
                r.field("z5 (OTP)", format!("{:08x}", z[4]));
            }
            IntegrityAlg::Zuc => {
                r.field("ZUC IV (EIA3 4.3)", hex::encode(&sage::eia3_iv(&p.params)));
                let words = p.bits.div_ceil(32) + 2;
                r.field(
                    "keystream words L",
                    format!("{words} (= ceil(LENGTH / 32) + 2)"),
                );
            }
            _ => {}
        }
    }
    if let Some(expect) = &a.expect {
        let got = hex::decode_array::<4>(expect, "MAC").map_err(|e| format!("--expect: {e}"))?;
        let ok =
            verify_mac(alg, &p.key, &p.params, &p.data, p.bits, &got).map_err(|e| e.to_string())?;
        r.field("received MAC", hex::encode(&got));
        r.field("check", if ok { "OK" } else { "FAILED" });
        if !ok {
            return Err(format!(
                "MAC mismatch: received {}, computed {}",
                hex::encode(&got),
                hex::encode(&m)
            ));
        }
    }
    Ok(r)
}
