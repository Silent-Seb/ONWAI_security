//! The NAS COUNT (TS 24.501 4.4.3.1, TS 33.501 6.4.3.1, TS 33.401 8.1.1).
//!
//! 24 bits: `NAS OVERFLOW` (16 bits) ‖ `NAS SQN` (8 bits). As an algorithm input it is padded with eight zero bits in front to 32 bits.

use crate::Error;

/// A 24-bit NAS COUNT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct NasCount {
    /// The overflow counter, incremented each time the SQN wraps from 255 to 0.
    pub overflow: u16,
    /// The sequence number carried in every protected message.
    pub sqn: u8,
}

impl NasCount {
    /// The largest value: overflow 0xFFFF, SQN 0xFF.
    pub const MAX: Self = Self {
        overflow: 0xFFFF,
        sqn: 0xFF,
    };

    /// From the 24-bit value (the top octet must be zero).
    pub fn from_value(v: u32) -> Result<Self, Error> {
        if v >> 24 != 0 {
            return Err(Error::InvalidParameter("a NAS COUNT has 24 bits"));
        }
        Ok(Self {
            overflow: (v >> 8) as u16,
            sqn: v as u8,
        })
    }

    /// The 24-bit value, which is also the 32-bit algorithm COUNT input (`0x00 ‖ NAS COUNT`).
    pub fn value(self) -> u32 {
        u32::from(self.overflow) << 8 | u32::from(self.sqn)
    }

    /// The count after this one; `Err(CountWrap)` at the largest value.
    pub fn next(self) -> Result<Self, Error> {
        Self::from_value(self.value() + 1).map_err(|_| Error::CountWrap)
    }

    /// The count after this one, wrapping to 0 (allowed only with the null integrity algorithm, 4.4.3.5).
    pub fn next_wrapping(self) -> Self {
        self.next().unwrap_or_default()
    }

    /// The receiver's estimate for a message carrying `sqn` (TS 24.501 4.4.3.1): the SQN of the message, with the smallest overflow
    /// counter that makes the COUNT **higher** than `last_accepted`. Without a previous message the overflow is 0.
    pub fn estimate(last_accepted: Option<Self>, sqn: u8) -> Result<Self, Error> {
        let Some(last) = last_accepted else {
            return Ok(Self { overflow: 0, sqn });
        };
        if sqn > last.sqn {
            Ok(Self {
                overflow: last.overflow,
                sqn,
            })
        } else {
            let overflow = last.overflow.checked_add(1).ok_or(Error::CountWrap)?;
            Ok(Self { overflow, sqn })
        }
    }

    /// Like [`estimate`](Self::estimate) for a sequence number of fewer bits (the EPS SERVICE REQUEST carries 5): the smallest COUNT
    /// higher than `last_accepted` whose low `bits` bits are `sqn_low`.
    pub fn estimate_short(
        last_accepted: Option<Self>,
        sqn_low: u8,
        bits: u32,
    ) -> Result<Self, Error> {
        let mask = (1u32 << bits) - 1;
        let low = u32::from(sqn_low) & mask;
        let Some(last) = last_accepted else {
            return Self::from_value(low);
        };
        let mut c = (last.value() & !mask) | low;
        if c <= last.value() {
            c += mask + 1;
        }
        Self::from_value(c).map_err(|_| Error::CountWrap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_round_trip_and_order() {
        let c = NasCount::from_value(0x01_02_03).unwrap();
        assert_eq!((c.overflow, c.sqn), (0x0102, 0x03));
        assert_eq!(c.value(), 0x010203);
        assert!(NasCount::from_value(0x100_0000).is_err());
        assert!(NasCount::from_value(0x100).unwrap() > NasCount::from_value(0xFF).unwrap());
    }

    #[test]
    fn next_and_wrap() {
        let c = NasCount {
            overflow: 3,
            sqn: 255,
        };
        assert_eq!(
            c.next().unwrap(),
            NasCount {
                overflow: 4,
                sqn: 0
            }
        );
        assert_eq!(NasCount::MAX.next(), Err(Error::CountWrap));
        assert_eq!(NasCount::MAX.next_wrapping(), NasCount::default());
    }

    #[test]
    fn estimation_picks_the_next_higher_count() {
        let last = Some(NasCount {
            overflow: 7,
            sqn: 200,
        });
        assert_eq!(
            NasCount::estimate(last, 201).unwrap(),
            NasCount {
                overflow: 7,
                sqn: 201
            }
        );
        assert_eq!(
            NasCount::estimate(last, 5).unwrap(),
            NasCount {
                overflow: 8,
                sqn: 5
            }
        );
        // the same SQN again is a COUNT one overflow higher, never a replay of the old COUNT
        assert_eq!(
            NasCount::estimate(last, 200).unwrap(),
            NasCount {
                overflow: 8,
                sqn: 200
            }
        );
        assert_eq!(NasCount::estimate(None, 9).unwrap().value(), 9);
        assert_eq!(
            NasCount::estimate(Some(NasCount::MAX), 3),
            Err(Error::CountWrap)
        );
    }

    #[test]
    fn short_sequence_numbers() {
        let last = Some(NasCount::from_value(0x105).unwrap());
        assert_eq!(
            NasCount::estimate_short(last, 0x06, 5).unwrap().value(),
            0x106
        );
        assert_eq!(
            NasCount::estimate_short(last, 0x05, 5).unwrap().value(),
            0x125
        );
        assert_eq!(
            NasCount::estimate_short(None, 0x1F, 5).unwrap().value(),
            0x1F
        );
    }
}
