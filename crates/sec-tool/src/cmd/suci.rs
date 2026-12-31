//! `onwai-sec suci …`: SUCI concealment and de-concealment (TS 33.501 clause 6.12 and Annex C).

use clap::{Args, Subcommand, ValueEnum};
use sec_core::{Plmn, hex, rng::OsRng};
use sec_suci::{
    HomeNetwork, HomeNetworkKey, PrivateKey, Profile, RoutingIndicator, Scheme, Subscriber, Suci,
    conceal::{self, deconceal_with_trace},
    ecies, x963,
};

use crate::out::Report;

/// SUCI commands.
#[derive(Debug, Subcommand)]
pub enum SuciCommand {
    /// Conceals a SUPI into a SUCI (what the UE does). With --explain: ephemeral key, shared secret, EK, ICB, MK, ciphertext, tag.
    Conceal(ConcealArgs),
    /// De-conceals a SUCI with the home network private key (what the SIDF does); a wrong key or a forged SUCI gives exit code 1.
    Deconceal(DeconcealArgs),
    /// Parses a SUCI (binary 5GS mobile identity, `suci-0-…` text or NAI) and shows its fields; the null scheme also shows the SUPI.
    Decode(SuciArg),
    /// Generates a home network key pair, or derives the public key from a private key.
    Keygen(KeygenArgs),
    /// The ANSI-X9.63 KDF with SHA-256 (SEC 1 §3.6.1) on its own, to check one step of the ECIES key derivation.
    X963(X963Args),
}

/// The protection scheme.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SchemeArg {
    /// Null scheme (0x0): no protection.
    #[value(alias = "0")]
    Null,
    /// ECIES profile A (0x1): X25519.
    #[value(alias = "profile-a", alias = "1")]
    A,
    /// ECIES profile B (0x2): secp256r1 with point compression.
    #[value(alias = "profile-b", alias = "2")]
    B,
}

impl From<SchemeArg> for Scheme {
    fn from(s: SchemeArg) -> Self {
        match s {
            SchemeArg::Null => Self::Null,
            SchemeArg::A => Self::ProfileA,
            SchemeArg::B => Self::ProfileB,
        }
    }
}

/// The ECIES profile for `keygen`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProfileArg {
    /// Profile A, X25519.
    #[value(alias = "1")]
    A,
    /// Profile B, secp256r1.
    #[value(alias = "2")]
    B,
}

impl From<ProfileArg> for Profile {
    fn from(p: ProfileArg) -> Self {
        match p {
            ProfileArg::A => Self::A,
            ProfileArg::B => Self::B,
        }
    }
}

/// `suci conceal` arguments.
#[derive(Debug, Args)]
pub struct ConcealArgs {
    /// Protection scheme: null, a, b.
    #[arg(long, value_enum)]
    scheme: SchemeArg,
    /// IMSI-based SUPI: the home PLMN (MCC+MNC, 5 or 6 digits). Needs --msin; exclusive with --nai.
    #[arg(long, requires = "msin", conflicts_with = "nai")]
    plmn: Option<String>,
    /// IMSI-based SUPI: the MSIN digits.
    #[arg(long)]
    msin: Option<String>,
    /// Stand-alone non-public network: the NID, 11 hex digits. Needs --plmn.
    #[arg(long, requires = "plmn")]
    nid: Option<String>,
    /// Network specific identifier SUPI as `username@realm` (the realm stays in the clear).
    #[arg(long)]
    nai: Option<String>,
    /// Routing indicator, 1 to 4 digits (the value for "none" is 0).
    #[arg(long, default_value = "0")]
    routing_indicator: String,
    /// Home network public key identifier (0-254); the null scheme always uses 0.
    #[arg(long, default_value_t = 0)]
    hn_key_id: u8,
    /// Home network public key: 32 octets (profile A) or SEC 1 compressed/uncompressed (profile B), hex. Not needed for the null scheme.
    #[arg(long)]
    hn_public: Option<String>,
    /// The UE's ephemeral private key, 32 octets hex. Without it a fresh random key is used. Only for reproducing test data.
    #[arg(long)]
    ephemeral_private: Option<String>,
}

/// A SUCI given in one of its encodings.
#[derive(Debug, Args)]
pub struct SuciArg {
    /// A SUCI as text: `suci-0-MCC-MNC-RI-SCHEME-KEYID-OUTPUT` or the NAI form `type0.rid…​.schid…​.hnkey…​.…@realm`.
    #[arg(long, conflicts_with_all = ["mobile_identity", "lv_e"])]
    suci: Option<String>,
    /// The contents of the 5GS mobile identity IE (from the octet with type of identity and SUPI format), hex.
    #[arg(long, conflicts_with = "lv_e")]
    mobile_identity: Option<String>,
    /// The whole IE as LV-E (two octets of length first), hex.
    #[arg(long)]
    lv_e: Option<String>,
    /// MNC length (2 or 3) of the home PLMN for the NAI form of an IMSI-based SUCI, whose realm pads the MNC to three digits.
    #[arg(long)]
    mnc_len: Option<usize>,
}

/// `suci deconceal` arguments.
#[derive(Debug, Args)]
pub struct DeconcealArgs {
    #[command(flatten)]
    suci: SuciArg,
    /// The home network private key for the SUCI's scheme and key identifier, 32 octets hex (not needed for the null scheme).
    #[arg(long)]
    hn_private: Option<String>,
}

/// `suci keygen` arguments.
#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// Profile: a or b.
    #[arg(long, value_enum)]
    profile: ProfileArg,
    /// Derive the public key of this private key (32 octets hex) instead of generating a new pair.
    #[arg(long)]
    private: Option<String>,
}

/// `suci x963` arguments.
#[derive(Debug, Args)]
pub struct X963Args {
    /// The shared secret Z, hex.
    #[arg(long)]
    z: String,
    /// SharedInfo, hex (for the profiles: the ephemeral public key octets).
    #[arg(long, default_value = "")]
    info: String,
    /// Output length in octets (at most 65536: the ECIES profiles need 32 to 64).
    #[arg(long)]
    len: usize,
}

fn key32(text: &str, flag: &str) -> Result<PrivateKey, String> {
    hex::decode_array::<32>(text, "private key")
        .map(PrivateKey::new)
        .map_err(|e| format!("{flag}: {e}"))
}

fn parse_suci(a: &SuciArg) -> Result<Suci, String> {
    match (&a.suci, &a.mobile_identity, &a.lv_e) {
        (Some(t), None, None) => {
            let t = t.trim();
            if t.starts_with("suci-") {
                t.parse().map_err(|e| format!("--suci: {e}"))
            } else {
                Suci::from_nai_with_mnc_len(t, a.mnc_len).map_err(|e| format!("--suci: {e}"))
            }
        }
        (None, Some(m), None) => {
            let b = hex::decode(m).map_err(|e| format!("--mobile-identity: {e}"))?;
            Suci::from_mobile_identity(&b).map_err(|e| format!("--mobile-identity: {e}"))
        }
        (None, None, Some(m)) => {
            let b = hex::decode(m).map_err(|e| format!("--lv-e: {e}"))?;
            Suci::from_lv_e(&b).map_err(|e| format!("--lv-e: {e}"))
        }
        _ => Err("give exactly one of --suci, --mobile-identity, --lv-e".into()),
    }
}

fn describe(r: &mut Report, s: &Suci) {
    r.field("supi_type", s.supi_type.value().to_string());
    match &s.home_network {
        HomeNetwork::Plmn(p) => {
            r.field("home_network", format!("MCC {} MNC {}", p.mcc(), p.mnc()));
        }
        HomeNetwork::Snpn { plmn, nid } => {
            r.field(
                "home_network",
                format!("MCC {} MNC {} NID {nid}", plmn.mcc(), plmn.mnc()),
            );
        }
        HomeNetwork::Realm(realm) => {
            r.field("home_network", realm.clone());
        }
    }
    r.field("routing_indicator", s.routing_indicator.as_str());
    r.field(
        "scheme",
        match s.scheme {
            Scheme::Null => "0 (null scheme)".to_owned(),
            Scheme::ProfileA => "1 (ECIES profile A)".to_owned(),
            Scheme::ProfileB => "2 (ECIES profile B)".to_owned(),
            Scheme::Proprietary(id) => format!("{id} (operator specific)"),
        },
    );
    r.field("hn_key_id", s.hn_key_id.to_string());
    r.field("scheme_output", hex::encode(&s.scheme_output));
    if let Some(p) = s.scheme.profile()
        && let Ok(parts) = ecies::split_output(p, &s.scheme_output)
    {
        r.field("  ephemeral_public", hex::encode(parts.ephemeral_public));
        r.field("  ciphertext", hex::encode(parts.ciphertext));
        r.field("  mac", hex::encode(parts.mac));
    }
}

fn forms(r: &mut Report, s: &Suci) {
    match s.to_sbi_string() {
        Ok(t) => {
            r.field("suci", t);
        }
        Err(_) => {
            // only IMSI-based SUCIs have the suci-0-… text
        }
    }
    if let Ok(nai) = s.to_nai() {
        r.field("suci_nai", nai);
    }
    r.field("mobile_identity", hex::encode(&s.to_mobile_identity()));
    if let Ok(lv) = s.to_lv_e() {
        r.field("mobile_identity_lv_e", hex::encode(&lv));
    }
}

fn derived(r: &mut Report, d: &ecies::Derived) {
    r.field("shared_secret_z", d.shared.to_hex());
    r.field("enc_key_ek", d.enc_key.to_hex());
    r.field("icb", d.icb.to_hex());
    r.field("mac_key_mk", d.mac_key.to_hex());
}

/// Runs a subcommand.
pub fn run(c: &SuciCommand, explain: bool) -> Result<Report, String> {
    match c {
        SuciCommand::Conceal(a) => {
            let subscriber = match (&a.plmn, &a.msin, &a.nai) {
                (Some(p), Some(m), None) => {
                    Subscriber::imsi(Plmn::parse(p).map_err(|e| format!("--plmn: {e}"))?, m)
                }
                (None, None, Some(n)) => {
                    let (u, realm) = n.rsplit_once('@').ok_or("--nai: expected username@realm")?;
                    Subscriber::nai(u, realm)
                }
                _ => return Err("give either --plmn with --msin, or --nai".into()),
            }
            .map_err(|e| e.to_string())?;
            let scheme: Scheme = a.scheme.into();
            let ri = RoutingIndicator::new(&a.routing_indicator).map_err(|e| e.to_string())?;
            let hn = match (&a.hn_public, scheme) {
                (Some(p), _) => Some(HomeNetworkKey {
                    id: a.hn_key_id,
                    public: hex::decode(p).map_err(|e| format!("--hn-public: {e}"))?,
                }),
                (None, Scheme::Null) => None,
                (None, _) => return Err("--hn-public is required for ECIES".into()),
            };
            let eph = match (&a.ephemeral_private, scheme.profile()) {
                (Some(k), _) => Some(key32(k, "--ephemeral-private")?),
                (None, Some(p)) => Some(ecies::generate_private_key(p, &mut OsRng)),
                (None, None) => None,
            };
            let out = conceal::conceal_with_ephemeral(
                &subscriber,
                scheme,
                &ri,
                hn.as_ref(),
                eph.as_ref(),
            )
            .map_err(|e| e.to_string())?;
            let suci = match &a.nid {
                Some(nid) => out.suci.with_nid(nid).map_err(|e| format!("--nid: {e}"))?,
                None => out.suci,
            };
            let mut r = Report::new("SUCI concealment (TS 33.501 6.12.2, Annex C)");
            r.field("supi", subscriber.supi());
            if explain {
                r.field("scheme_input", hex::encode(&subscriber.scheme_input()));
                if let Some(e) = &out.encrypted {
                    r.field(
                        "ephemeral_private",
                        eph.as_ref().map(|k| k.to_hex()).unwrap_or_default(),
                    );
                    r.field("ephemeral_public", hex::encode(&e.ephemeral_public));
                    derived(&mut r, &e.derived);
                    r.field("ciphertext", hex::encode(&e.ciphertext));
                    r.field("mac_tag", hex::encode(&e.mac));
                }
            }
            describe(&mut r, &suci);
            forms(&mut r, &suci);
            Ok(r)
        }
        SuciCommand::Deconceal(a) => {
            let suci = parse_suci(&a.suci)?;
            let key = a
                .hn_private
                .as_deref()
                .map(|k| key32(k, "--hn-private"))
                .transpose()?;
            let (sub, d) = deconceal_with_trace(&suci, key.as_ref()).map_err(|e| e.to_string())?;
            let mut r = Report::new("SUCI de-concealment (TS 33.501 C.3.3)");
            r.field("supi", sub.supi());
            r.field("supi_type", suci.supi_type.value().to_string());
            r.field("scheme_input", hex::encode(&sub.scheme_input()));
            if let Some(d) = &d {
                r.field("mac_check", "ok");
                if explain {
                    derived(&mut r, d);
                }
            }
            Ok(r)
        }
        SuciCommand::Decode(a) => {
            let suci = parse_suci(a)?;
            let mut r = Report::new("SUCI fields");
            describe(&mut r, &suci);
            forms(&mut r, &suci);
            if suci.is_null_scheme() {
                r.field(
                    "supi",
                    suci.null_subscriber().map_err(|e| e.to_string())?.supi(),
                );
            }
            Ok(r)
        }
        SuciCommand::Keygen(a) => {
            let p: Profile = a.profile.into();
            let private = match &a.private {
                Some(k) => key32(k, "--private")?,
                None => ecies::generate_private_key(p, &mut OsRng),
            };
            let public = ecies::public_key(p, &private).map_err(|e| e.to_string())?;
            let mut r = Report::new(match p {
                Profile::A => "Home network key pair, profile A (X25519)",
                Profile::B => "Home network key pair, profile B (secp256r1)",
            });
            r.field("private_key", private.to_hex());
            r.field("public_key", hex::encode(&public));
            Ok(r)
        }
        SuciCommand::X963(a) => {
            let z = hex::decode(&a.z).map_err(|e| format!("--z: {e}"))?;
            let info = hex::decode(&a.info).map_err(|e| format!("--info: {e}"))?;
            if a.len > 65536 {
                return Err("--len: at most 65536 octets".into());
            }
            let k = x963::kdf(&z, &info, a.len).map_err(|e| e.to_string())?;
            let mut r = Report::new("ANSI-X9.63-KDF with SHA-256");
            r.field("key_data", hex::encode(&k));
            Ok(r)
        }
    }
}
