//! Concealment on the UE and de-concealment at the home network (TS 33.501 6.12.2, C.2, C.3).

use sec_core::rng::Rng;
use zeroize::Zeroizing;

use crate::{
    Error,
    ecies::{self, Derived, Encrypted, PrivateKey},
    subscriber::Subscriber,
    suci::{HomeNetwork, RoutingIndicator, Scheme, Suci},
};

/// A provisioned home network public key: its identifier (0-254, TS 24.501 §9.11.3.4) and the key itself (32 octets for
/// profile A, SEC 1 compressed or uncompressed for profile B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeNetworkKey {
    /// The home network public key identifier carried in the SUCI.
    pub id: u8,
    /// The public key octets.
    pub public: Vec<u8>,
}

/// A SUCI together with the intermediate keys of the ECIES run (`None` for the null scheme).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Concealed {
    /// The identifier to send.
    pub suci: Suci,
    /// Ephemeral key, ciphertext, tag and derived keys, for verification output.
    pub encrypted: Option<Encrypted>,
}

fn clear_fields(subscriber: &Subscriber) -> HomeNetwork {
    match subscriber {
        Subscriber::Imsi { plmn, .. } => HomeNetwork::Plmn(*plmn),
        Subscriber::Nai { realm, .. } => HomeNetwork::Realm(realm.clone()),
    }
}

/// UE side with a fresh ephemeral key from `rng`. For the null scheme `home_key` is not used and may be `None`.
pub fn conceal(
    subscriber: &Subscriber,
    scheme: Scheme,
    routing_indicator: &RoutingIndicator,
    home_key: Option<&HomeNetworkKey>,
    rng: &mut impl Rng,
) -> Result<Suci, Error> {
    let eph = scheme
        .profile()
        .map(|p| ecies::generate_private_key(p, rng));
    conceal_with_ephemeral(
        subscriber,
        scheme,
        routing_indicator,
        home_key,
        eph.as_ref(),
    )
    .map(|c| c.suci)
}

/// UE side with a given ephemeral private key (needed to reproduce test data). `ephemeral` is ignored for the null scheme and
/// required for profiles A and B. Proprietary schemes cannot be concealed here.
pub fn conceal_with_ephemeral(
    subscriber: &Subscriber,
    scheme: Scheme,
    routing_indicator: &RoutingIndicator,
    home_key: Option<&HomeNetworkKey>,
    ephemeral: Option<&PrivateKey>,
) -> Result<Concealed, Error> {
    let input = subscriber.scheme_input();
    let (hn_key_id, output, encrypted) = match scheme {
        Scheme::Null => (0, input, None),
        Scheme::ProfileA | Scheme::ProfileB => {
            // TS 23.003 2.2B: an anonymous SUCI uses the null scheme
            if input.is_empty() {
                return Err(Error::InvalidInput(
                    "an empty username (anonymous SUCI) goes with the null scheme",
                ));
            }
            let profile = scheme.profile().expect("ECIES scheme has a profile");
            let key = home_key.ok_or(Error::InvalidInput(
                "a home network public key is needed for ECIES",
            ))?;
            let eph = ephemeral.ok_or(Error::InvalidInput(
                "an ephemeral private key is needed for ECIES",
            ))?;
            let e = ecies::encrypt(profile, &key.public, eph, &input)?;
            (key.id, e.scheme_output(), Some(e))
        }
        Scheme::Proprietary(id) => return Err(Error::UnsupportedScheme(id)),
    };
    let suci = Suci::new(
        subscriber.supi_type(),
        clear_fields(subscriber),
        routing_indicator.clone(),
        scheme,
        hn_key_id,
        output,
    )?;
    Ok(Concealed { suci, encrypted })
}

/// Home network side: recovers the subscriber. `home_private` is the private key for `suci.hn_key_id` and the scheme (the
/// caller selects it; a SIDF holds several). Null-scheme SUCIs need no key and `home_private` may be `None`.
pub fn deconceal(suci: &Suci, home_private: Option<&PrivateKey>) -> Result<Subscriber, Error> {
    deconceal_with_trace(suci, home_private).map(|(s, _)| s)
}

/// [`deconceal`] that also returns the derived ECIES keys.
pub fn deconceal_with_trace(
    suci: &Suci,
    home_private: Option<&PrivateKey>,
) -> Result<(Subscriber, Option<Derived>), Error> {
    let (input, derived): (Zeroizing<Vec<u8>>, Option<Derived>) = match suci.scheme {
        Scheme::Null => (Zeroizing::new(suci.scheme_output.clone()), None),
        Scheme::ProfileA | Scheme::ProfileB => {
            let profile = suci.scheme.profile().expect("ECIES scheme has a profile");
            let key = home_private.ok_or(Error::InvalidInput(
                "the home network private key is needed for ECIES",
            ))?;
            let (plain, d) = ecies::decrypt(profile, key, &suci.scheme_output)?;
            (plain, Some(d))
        }
        Scheme::Proprietary(id) => return Err(Error::UnsupportedScheme(id)),
    };
    let subscriber = Subscriber::from_scheme_input(suci.supi_type, &suci.home_network, &input)?;
    Ok((subscriber, derived))
}
