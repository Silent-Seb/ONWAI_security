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

/// Defines a fixed-size value that is not a long-term key but must not be printed or compared with `==` on its bytes either: the expected
/// response XRES* held by the AUSF until the UE answers (whoever knows it can answer the challenge without the key). `Debug` redacts it, equality is
/// constant time, the octets are wiped on drop. `sensitive_bytes!(ResStar, 16, "RES*");` has the same accessors as [`public_bytes!`].
#[macro_export]
macro_rules! sensitive_bytes {
    ($name:ident, $len:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Parses hex text of the exact length.
            pub fn from_hex(text: &str) -> Result<Self, $crate::Error> {
                $crate::hex::decode_array::<$len>(text, stringify!($name)).map(Self)
            }
            /// Lower-case hex (tools and known-answer tests only).
            pub fn to_hex(&self) -> String {
                $crate::hex::encode(&self.0)
            }
            /// The octets.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                bool::from(::subtle::ConstantTimeEq::ct_eq(&self.0[..], &other.0[..]))
            }
        }
        impl Eq for $name {}

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}(****)", stringify!($name))
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                ::zeroize::Zeroize::zeroize(&mut self.0);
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

    sensitive_bytes!(Demo, 4, "A demo response.");

    #[test]
    fn sensitive_values_do_not_print_and_compare_by_value() {
        let a = Demo([1, 2, 3, 4]);
        assert_eq!(format!("{a:?}"), "Demo(****)");
        assert!(!format!("{a:?}").contains("01020304"));
        assert_eq!(a, Demo::from_hex("01020304").unwrap());
        assert_ne!(a, Demo([1, 2, 3, 5]));
        assert_eq!(a.to_hex(), "01020304");
        assert_eq!(a.as_bytes(), &[1, 2, 3, 4]);
    }

    #[test]
    fn parse_print() {
        let r = Rand::from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        assert_eq!(r.to_hex(), "000102030405060708090a0b0c0d0e0f");
        assert_eq!(format!("{r:?}"), "Rand(000102030405060708090a0b0c0d0e0f)");
        assert!(Autn::from_hex("00").is_err());
    }
}
