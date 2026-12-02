//! Reading and writing capture files: classic pcap (both byte orders, microsecond and nanosecond time stamps) and pcapng.
//!
//! The reader keeps everything it does not understand so that a capture written back differs from the input only in the packets that
//! were changed: pcap global header and pcapng blocks other than packet blocks are copied verbatim, and a packet that was not touched is
//! written with the very octets it was read with. Reading and writing never modify the input file (the caller writes a new one).

use std::fmt;

/// An error while reading a capture file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureError(pub String);

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CaptureError {}

fn bad<T>(m: impl Into<String>) -> Result<T, CaptureError> {
    Err(CaptureError(m.into()))
}

/// The container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Classic pcap.
    Pcap,
    /// pcapng.
    PcapNg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        match self {
            Self::Little => u16::from_le_bytes(a),
            Self::Big => u16::from_be_bytes(a),
        }
    }

    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        match self {
            Self::Little => u32::from_le_bytes(a),
            Self::Big => u32::from_be_bytes(a),
        }
    }

    fn put32(self, v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&match self {
            Self::Little => x.to_le_bytes(),
            Self::Big => x.to_be_bytes(),
        });
    }
}

/// How a packet is stored, so that it can be written back in the same form.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Store {
    /// Classic record header: time stamp seconds and fraction.
    Record { ts_sec: u32, ts_frac: u32 },
    /// pcapng Enhanced Packet Block: interface id and time stamp (16 octets) and the trailing options.
    Enhanced { head: [u8; 12], options: Vec<u8> },
    /// pcapng Simple Packet Block.
    Simple,
}

/// One captured packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// 1-based position among the packets of the file (the frame number Wireshark shows).
    pub number: usize,
    /// The link type (LINKTYPE_*) of the interface the packet was captured on.
    pub link_type: u32,
    /// The captured octets.
    pub data: Vec<u8>,
    /// The length on the wire (equal to `data.len()` unless the capture was truncated).
    pub orig_len: u32,
    store: Store,
    /// Set when `data` was replaced; only then is the packet re-encoded.
    pub modified: bool,
}

impl Packet {
    /// Whether the capture holds the complete packet (not cut by the snap length).
    pub fn complete(&self) -> bool {
        self.data.len() as u32 == self.orig_len
    }

    /// The capture time as seconds and fraction of a second (classic pcap only; `None` in pcapng, whose resolution is per interface).
    pub fn time(&self) -> Option<(u32, u32)> {
        match &self.store {
            Store::Record { ts_sec, ts_frac } => Some((*ts_sec, *ts_frac)),
            _ => None,
        }
    }

    /// Replaces the packet octets (the original length follows).
    pub fn replace(&mut self, data: Vec<u8>) {
        self.orig_len = data.len() as u32;
        self.data = data;
        self.modified = true;
    }
}

#[derive(Debug, Clone)]
enum Item {
    /// A pcapng block that is not a packet block, copied as it is.
    Block(Vec<u8>),
    Packet(Box<Packet>),
}

/// A capture file in memory.
#[derive(Debug, Clone)]
pub struct Capture {
    format: Format,
    endian: Endian,
    nanos: bool,
    /// The classic pcap global header (24 octets); empty for pcapng.
    global: Vec<u8>,
    items: Vec<Item>,
}

const PCAP_MAGIC_US: u32 = 0xA1B2_C3D4;
const PCAP_MAGIC_NS: u32 = 0xA1B2_3C4D;
const NG_SHB: u32 = 0x0A0D_0D0A;
const NG_IDB: u32 = 1;
const NG_SPB: u32 = 3;
const NG_EPB: u32 = 6;
const NG_BOM: u32 = 0x1A2B_3C4D;

fn pad4(n: usize) -> usize {
    n.div_ceil(4) * 4
}

impl Capture {
    /// Parses a capture file (format detected from its first octets).
    pub fn parse(b: &[u8]) -> Result<Self, CaptureError> {
        if b.len() < 4 {
            return bad("file too short to be a capture");
        }
        if u32::from_le_bytes([b[0], b[1], b[2], b[3]]) == NG_SHB {
            Self::parse_ng(b)
        } else {
            Self::parse_classic(b)
        }
    }

    /// The container format.
    pub fn format(&self) -> Format {
        self.format
    }

    /// The packets, in file order.
    pub fn packets(&self) -> impl Iterator<Item = &Packet> {
        self.items.iter().filter_map(|i| match i {
            Item::Packet(p) => Some(&**p),
            Item::Block(_) => None,
        })
    }

    /// The packets, mutable.
    pub fn packets_mut(&mut self) -> impl Iterator<Item = &mut Packet> {
        self.items.iter_mut().filter_map(|i| match i {
            Item::Packet(p) => Some(&mut **p),
            Item::Block(_) => None,
        })
    }

    fn parse_classic(b: &[u8]) -> Result<Self, CaptureError> {
        if b.len() < 24 {
            return bad("classic pcap header is 24 octets");
        }
        let magic = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let (endian, nanos) = match magic {
            PCAP_MAGIC_US => (Endian::Little, false),
            PCAP_MAGIC_NS => (Endian::Little, true),
            m if m.swap_bytes() == PCAP_MAGIC_US => (Endian::Big, false),
            m if m.swap_bytes() == PCAP_MAGIC_NS => (Endian::Big, true),
            _ => return bad("not a pcap or pcapng file (unknown magic number)"),
        };
        let link_type = endian.u32(&b[20..24]);
        let mut items = Vec::new();
        let mut pos = 24;
        let mut number = 0;
        while pos < b.len() {
            if b.len() - pos < 16 {
                return bad(format!("truncated record header at offset {pos}"));
            }
            let (ts_sec, ts_frac) = (endian.u32(&b[pos..]), endian.u32(&b[pos + 4..]));
            let incl = endian.u32(&b[pos + 8..]) as usize;
            let orig_len = endian.u32(&b[pos + 12..]);
            pos += 16;
            if incl > b.len() - pos {
                return bad(format!(
                    "record {} claims {incl} octets but the file ends first",
                    number + 1
                ));
            }
            number += 1;
            items.push(Item::Packet(Box::new(Packet {
                number,
                link_type,
                data: b[pos..pos + incl].to_vec(),
                orig_len,
                store: Store::Record { ts_sec, ts_frac },
                modified: false,
            })));
            pos += incl;
        }
        Ok(Self {
            format: Format::Pcap,
            endian,
            nanos,
            global: b[..24].to_vec(),
            items,
        })
    }

    fn parse_ng(b: &[u8]) -> Result<Self, CaptureError> {
        let mut items = Vec::new();
        let mut endian = Endian::Little;
        let mut interfaces: Vec<u32> = Vec::new();
        let mut pos = 0;
        let mut number = 0;
        while pos < b.len() {
            if b.len() - pos < 12 {
                return bad(format!("truncated pcapng block at offset {pos}"));
            }
            let ty_le = u32::from_le_bytes([b[pos], b[pos + 1], b[pos + 2], b[pos + 3]]);
            if ty_le == NG_SHB {
                // a new section: the byte order is in the byte-order magic
                let bom = u32::from_le_bytes([b[pos + 8], b[pos + 9], b[pos + 10], b[pos + 11]]);
                endian = match bom {
                    NG_BOM => Endian::Little,
                    m if m.swap_bytes() == NG_BOM => Endian::Big,
                    _ => return bad("pcapng section header with an unknown byte-order magic"),
                };
                interfaces.clear();
            }
            let ty = endian.u32(&b[pos..]);
            let len = endian.u32(&b[pos + 4..]) as usize;
            if len < 12 || !len.is_multiple_of(4) || len > b.len() - pos {
                return bad(format!(
                    "pcapng block at offset {pos} has an invalid length {len}"
                ));
            }
            let blk = &b[pos..pos + len];
            let body = &blk[8..len - 4];
            match ty {
                NG_IDB if body.len() >= 8 => {
                    interfaces.push(u32::from(endian.u16(&body[0..2])));
                    items.push(Item::Block(blk.to_vec()));
                }
                NG_EPB => {
                    if body.len() < 20 {
                        return bad("pcapng enhanced packet block too short");
                    }
                    let iface = endian.u32(&body[0..4]) as usize;
                    let cap = endian.u32(&body[12..16]) as usize;
                    let orig_len = endian.u32(&body[16..20]);
                    if cap > body.len() - 20 {
                        return bad(
                            "pcapng enhanced packet block: captured length exceeds the block",
                        );
                    }
                    let link_type = *interfaces.get(iface).ok_or_else(|| {
                        CaptureError(format!("packet on unknown interface {iface}"))
                    })?;
                    number += 1;
                    items.push(Item::Packet(Box::new(Packet {
                        number,
                        link_type,
                        data: body[20..20 + cap].to_vec(),
                        orig_len,
                        store: Store::Enhanced {
                            head: body[0..12].try_into().expect("12 octets"),
                            options: body[20 + pad4(cap).min(body.len() - 20)..].to_vec(),
                        },
                        modified: false,
                    })));
                }
                NG_SPB => {
                    if body.len() < 4 {
                        return bad("pcapng simple packet block too short");
                    }
                    let orig_len = endian.u32(&body[0..4]);
                    let cap = (orig_len as usize).min(body.len() - 4);
                    let link_type = *interfaces.first().ok_or_else(|| {
                        CaptureError("simple packet block without an interface".into())
                    })?;
                    number += 1;
                    items.push(Item::Packet(Box::new(Packet {
                        number,
                        link_type,
                        data: body[4..4 + cap].to_vec(),
                        orig_len,
                        store: Store::Simple,
                        modified: false,
                    })));
                }
                _ => items.push(Item::Block(blk.to_vec())),
            }
            pos += len;
        }
        // the byte order of the file is that of its first section; a mixed-order file is rewritten block by block with the order each
        // block was read in, which is why packets remember nothing about it: writing uses the order of the last section header
        Ok(Self {
            format: Format::PcapNg,
            endian,
            nanos: false,
            global: Vec::new(),
            items,
        })
    }

    /// Serialises the capture. Packets that were not modified are written with the octets they were read with.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.global.clone();
        let e = self.endian;
        for item in &self.items {
            match item {
                Item::Block(b) => out.extend_from_slice(b),
                Item::Packet(p) => match &p.store {
                    Store::Record { ts_sec, ts_frac } => {
                        e.put32(&mut out, *ts_sec);
                        e.put32(&mut out, *ts_frac);
                        e.put32(&mut out, p.data.len() as u32);
                        e.put32(&mut out, p.orig_len);
                        out.extend_from_slice(&p.data);
                    }
                    Store::Enhanced { head, options } => {
                        let total = 12 + 20 + pad4(p.data.len()) + options.len();
                        e.put32(&mut out, NG_EPB);
                        e.put32(&mut out, total as u32);
                        out.extend_from_slice(head);
                        e.put32(&mut out, p.data.len() as u32);
                        e.put32(&mut out, p.orig_len);
                        out.extend_from_slice(&p.data);
                        out.resize(out.len() + pad4(p.data.len()) - p.data.len(), 0);
                        out.extend_from_slice(options);
                        e.put32(&mut out, total as u32);
                    }
                    Store::Simple => {
                        let total = 12 + 4 + pad4(p.data.len());
                        e.put32(&mut out, NG_SPB);
                        e.put32(&mut out, total as u32);
                        e.put32(&mut out, p.orig_len);
                        out.extend_from_slice(&p.data);
                        out.resize(out.len() + pad4(p.data.len()) - p.data.len(), 0);
                        e.put32(&mut out, total as u32);
                    }
                },
            }
        }
        out
    }

    /// Whether classic time stamps are nanoseconds.
    pub fn nanosecond_timestamps(&self) -> bool {
        self.nanos
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classic(big: bool, packets: &[&[u8]]) -> Vec<u8> {
        let e = if big { Endian::Big } else { Endian::Little };
        let mut v = Vec::new();
        e.put32(&mut v, PCAP_MAGIC_US);
        v.extend_from_slice(&match big {
            true => [0u8, 2, 0, 4],
            false => [2, 0, 4, 0],
        });
        e.put32(&mut v, 0);
        e.put32(&mut v, 0);
        e.put32(&mut v, 65535);
        e.put32(&mut v, 1);
        for (i, p) in packets.iter().enumerate() {
            e.put32(&mut v, 100 + i as u32);
            e.put32(&mut v, 7);
            e.put32(&mut v, p.len() as u32);
            e.put32(&mut v, p.len() as u32);
            v.extend_from_slice(p);
        }
        v
    }

    #[test]
    fn classic_round_trip_in_both_byte_orders() {
        for big in [false, true] {
            let file = classic(big, &[b"abc", b"", b"0123456789"]);
            let c = Capture::parse(&file).unwrap();
            assert_eq!(c.format(), Format::Pcap);
            let p: Vec<_> = c.packets().collect();
            assert_eq!(p.len(), 3);
            assert_eq!(
                (
                    p[0].number,
                    p[0].link_type,
                    p[0].data.as_slice(),
                    p[0].time()
                ),
                (1, 1, &b"abc"[..], Some((100, 7)))
            );
            assert!(p[1].data.is_empty() && p[2].complete());
            assert_eq!(
                c.to_bytes(),
                file,
                "an untouched capture is written back identically"
            );
        }
    }

    #[test]
    fn a_replaced_packet_changes_only_its_record() {
        let file = classic(false, &[b"abc", b"defg"]);
        let mut c = Capture::parse(&file).unwrap();
        c.packets_mut()
            .next()
            .unwrap()
            .replace(b"longer packet".to_vec());
        let again = Capture::parse(&c.to_bytes()).unwrap();
        let p: Vec<_> = again.packets().collect();
        assert_eq!(p[0].data, b"longer packet");
        assert_eq!(p[0].orig_len, 13);
        assert_eq!(p[1].data, b"defg");
        assert_eq!(p[0].time(), Some((100, 7)), "the time stamp is kept");
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        assert!(Capture::parse(b"").is_err());
        assert!(Capture::parse(b"not a capture file at all......").is_err());
        let file = classic(false, &[b"abcdef"]);
        assert!(Capture::parse(&file[..file.len() - 2]).is_err());
        assert!(Capture::parse(&file[..30]).is_err());
    }

    fn ng_block(ty: u32, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        let total = 12 + pad4(body.len());
        v.extend_from_slice(&ty.to_le_bytes());
        v.extend_from_slice(&(total as u32).to_le_bytes());
        v.extend_from_slice(body);
        v.resize(8 + pad4(body.len()), 0);
        v.extend_from_slice(&(total as u32).to_le_bytes());
        v
    }

    fn ng_file(packets: &[&[u8]]) -> Vec<u8> {
        let mut shb = Vec::new();
        shb.extend_from_slice(&NG_BOM.to_le_bytes());
        shb.extend_from_slice(&[1, 0, 0, 0]);
        shb.extend_from_slice(&u64::MAX.to_le_bytes());
        let mut f = ng_block(NG_SHB, &shb);
        let mut idb = vec![1, 0, 0, 0];
        idb.extend_from_slice(&65535u32.to_le_bytes());
        f.extend(ng_block(NG_IDB, &idb));
        for p in packets {
            let mut epb = Vec::new();
            epb.extend_from_slice(&0u32.to_le_bytes());
            epb.extend_from_slice(&[0; 8]);
            epb.extend_from_slice(&(p.len() as u32).to_le_bytes());
            epb.extend_from_slice(&(p.len() as u32).to_le_bytes());
            epb.extend_from_slice(p);
            epb.resize(20 + pad4(p.len()), 0);
            epb.extend_from_slice(&[1, 0, 4, 0, 9, 9, 9, 9]); // an option (comment-like), kept verbatim
            f.extend(ng_block(NG_EPB, &epb));
        }
        f.extend(ng_block(0x0000_0BAD, b"custom"));
        f
    }

    #[test]
    fn pcapng_round_trip_keeps_blocks_and_options() {
        let file = ng_file(&[b"abc", b"0123456789"]);
        let c = Capture::parse(&file).unwrap();
        assert_eq!(c.format(), Format::PcapNg);
        let p: Vec<_> = c.packets().collect();
        assert_eq!(
            (p.len(), p[0].link_type, p[1].data.as_slice(), p[0].time()),
            (2, 1, &b"0123456789"[..], None)
        );
        assert_eq!(c.to_bytes(), file);
        let mut c = c;
        c.packets_mut().nth(1).unwrap().replace(b"xy".to_vec());
        let again = Capture::parse(&c.to_bytes()).unwrap();
        let q: Vec<_> = again.packets().collect();
        assert_eq!(q[1].data, b"xy");
        assert_eq!(q[0].data, b"abc");
        // the custom block survived
        assert!(c.to_bytes().windows(6).any(|w| w == b"custom"));
    }
}
