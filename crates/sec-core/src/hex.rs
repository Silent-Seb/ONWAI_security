//! Minimal hex helpers. Decoding is strict: ASCII whitespace and an optional `0x` prefix are accepted, nothing else.

use crate::error::Error;

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Lower-case hex encoding.
pub fn encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 15)] as char);
    }
    s
}

fn nibble(c: char) -> Result<u8, Error> {
    match c {
        '0'..='9' => Ok(c as u8 - b'0'),
        'a'..='f' => Ok(c as u8 - b'a' + 10),
        'A'..='F' => Ok(c as u8 - b'A' + 10),
        _ => Err(Error::InvalidHexDigit(c)),
    }
}

/// Decodes hex text (case-insensitive; ASCII whitespace and a leading `0x` are ignored).
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    let t = text.trim();
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    let digits: Vec<char> = t.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return Err(Error::OddHexLength(digits.len()));
    }
    digits
        .chunks(2)
        .map(|p| Ok(nibble(p[0])? << 4 | nibble(p[1])?))
        .collect()
}

/// Decodes hex text into a fixed-size array, checking the length.
pub fn decode_array<const N: usize>(text: &str, what: &'static str) -> Result<[u8; N], Error> {
    let v = decode(text)?;
    <[u8; N]>::try_from(v.as_slice()).map_err(|_| Error::Length {
        what,
        expected: N,
        got: v.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_leniency() {
        assert_eq!(encode(&[0x00, 0xab, 0xFF]), "00abff");
        assert_eq!(decode("00 AB ff").unwrap(), [0, 0xab, 0xff]);
        assert_eq!(decode("0x6d").unwrap(), [0x6d]);
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(decode("abc"), Err(Error::OddHexLength(3)));
        assert_eq!(decode("zz"), Err(Error::InvalidHexDigit('z')));
        assert_eq!(
            decode_array::<4>("0102", "x"),
            Err(Error::Length {
                what: "x",
                expected: 4,
                got: 2
            })
        );
    }
}
