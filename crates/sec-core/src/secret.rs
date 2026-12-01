//! Secret byte strings: zeroized on drop, compared in constant time, never printed.
//!
//! [`Secret<N>`] is the generic container; later crates wrap it in distinct types (for example `Kausf`, `Kamf`) with
//! the [`secret_newtype!`](crate::secret_newtype) macro so that one key cannot be passed where another is expected.

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::{error::Error, hex};

/// `N` secret octets. `Debug` prints `Secret<N>(****)`, equality is constant time, the bytes are wiped on drop.
#[derive(Clone)]
pub struct Secret<const N: usize>([u8; N]);

/// A 128-bit secret (K, CK, IK, algorithm keys…).
pub type Key128 = Secret<16>;
/// A 256-bit secret (KASME, KAUSF, KAMF, KgNB…).
pub type Key256 = Secret<32>;

impl<const N: usize> Secret<N> {
    /// Wraps the bytes.
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Copies from a slice of exactly `N` octets.
    pub fn from_slice(bytes: &[u8], what: &'static str) -> Result<Self, Error> {
        <[u8; N]>::try_from(bytes)
            .map(Self)
            .map_err(|_| Error::Length {
                what,
                expected: N,
                got: bytes.len(),
            })
    }

    /// Parses hex text of exactly `N` octets.
    pub fn from_hex(text: &str, what: &'static str) -> Result<Self, Error> {
        hex::decode_array::<N>(text, what).map(Self)
    }

    /// The secret bytes. The name is deliberate: every call site is a place where key material leaves the container.
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    /// Lower-case hex of the secret (for tools and known-answer tests only).
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    /// Constant-time equality with another secret of the same size.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl<const N: usize> PartialEq for Secret<N> {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}
impl<const N: usize> Eq for Secret<N> {}

impl<const N: usize> core::fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Secret<{N}>(****)")
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> From<[u8; N]> for Secret<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

/// Defines a distinct secret type around [`Secret`]: `secret_newtype!(Kausf, 32, "KAUSF (TS 33.501 A.2)");`
///
/// The generated type has `new`, `from_hex`, `expose`, `to_hex`, constant-time `PartialEq` and a redacted `Debug`.
#[macro_export]
macro_rules! secret_newtype {
    ($name:ident, $len:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name($crate::secret::Secret<$len>);

        impl $name {
            /// Wraps the bytes.
            pub const fn new(bytes: [u8; $len]) -> Self {
                Self($crate::secret::Secret::new(bytes))
            }
            /// Parses hex text of the exact length.
            pub fn from_hex(text: &str) -> Result<Self, $crate::Error> {
                $crate::secret::Secret::from_hex(text, stringify!($name)).map(Self)
            }
            /// The secret bytes (every call site is a place where key material leaves the type).
            pub fn expose(&self) -> &[u8; $len] {
                self.0.expose()
            }
            /// Lower-case hex (tools and known-answer tests only).
            pub fn to_hex(&self) -> String {
                self.0.to_hex()
            }
            /// The inner [`Secret`](crate::secret::Secret), for APIs that take the generic container (for example a
            /// cipher key as `&Key128`).
            pub fn secret(&self) -> &$crate::secret::Secret<$len> {
                &self.0
            }
        }

        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, "{}(****)", stringify!($name))
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    secret_newtype!(Demo, 4, "A demo key.");

    #[test]
    fn debug_never_shows_the_bytes() {
        let k = Key128::new([0xAB; 16]);
        assert_eq!(format!("{k:?}"), "Secret<16>(****)");
        assert!(!format!("{k:?}").contains("ab"));
        let d = Demo::new([1, 2, 3, 4]);
        assert_eq!(format!("{d:?}"), "Demo(****)");
        assert_eq!(d.to_hex(), "01020304");
        assert_eq!(d.expose(), &[1, 2, 3, 4]);
        assert_eq!(d.secret().expose(), d.expose());
    }

    #[test]
    fn equality_and_parsing() {
        let a = Key128::from_hex("000102030405060708090a0b0c0d0e0f", "k").unwrap();
        let b = Key128::new(core::array::from_fn(|i| i as u8));
        assert_eq!(a, b);
        assert_ne!(a, Key128::new([0; 16]));
        assert!(Key128::from_hex("0102", "k").is_err());
        assert!(Key128::from_slice(&[0; 15], "k").is_err());
        assert_eq!(Demo::from_hex("01020304").unwrap(), Demo::new([1, 2, 3, 4]));
    }
}
