//! Fixed-size public values that travel over the air or between nodes in clear: RAND and AUTN.
//! (Unlike keys they may be printed and compared without constant-time care.)

/// Defines a public (non-secret) fixed-size value type: `public_bytes!(ResStar, 16, "RES*");`.
#[macro_export]
macro_rules! public_bytes {
    ($name:ident, $len:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Parses hex text of the exact length.
            pub fn from_hex(text: &str) -> Result<Self, $crate::Error> {
                $crate::hex::decode_array::<$len>(text, stringify!($name)).map(Self)
            }
            /// Lower-case hex.
            pub fn to_hex(&self) -> String {
                $crate::hex::encode(&self.0)
            }
            /// The octets.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }
    };
}

public_bytes!(Rand, 16, "The 128-bit random challenge RAND.");
public_bytes!(
    Autn,
    16,
    "The 128-bit authentication token AUTN = (SQN ⊕ AK) ‖ AMF ‖ MAC-A (TS 33.102 §6.3.2)."
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_print() {
        let r = Rand::from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        assert_eq!(r.to_hex(), "000102030405060708090a0b0c0d0e0f");
        assert_eq!(format!("{r:?}"), "Rand(000102030405060708090a0b0c0d0e0f)");
        assert!(Autn::from_hex("00").is_err());
    }
}
