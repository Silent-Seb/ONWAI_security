//! Link, IP and SCTP layers: just enough to find the SCTP packets of a capture, walk their chunks and write a changed packet back with
//! correct lengths and checksums.
//!
//! * Link layers: Ethernet (with 802.1Q / 802.1ad tags), Linux cooked v1 and v2, raw IP, BSD null / loopback.
//! * IPv4 (not fragmented) and IPv6 (SCTP as the next header, no extension headers).
//! * SCTP (RFC 4960): common header, chunks, the DATA chunk fields, and the CRC32c checksum of Appendix B.

/// LINKTYPE_NULL.
pub const LINKTYPE_NULL: u32 = 0;
/// LINKTYPE_ETHERNET.
pub const LINKTYPE_ETHERNET: u32 = 1;
/// LINKTYPE_RAW (also 12 and 14 on some systems).
pub const LINKTYPE_RAW: u32 = 101;
/// LINKTYPE_LOOP.
pub const LINKTYPE_LOOP: u32 = 108;
/// LINKTYPE_LINUX_SLL.
pub const LINKTYPE_SLL: u32 = 113;
/// LINKTYPE_LINUX_SLL2.
pub const LINKTYPE_SLL2: u32 = 276;

const PROTO_SCTP: u8 = 132;

/// The CRC32c (Castagnoli) used by SCTP, as RFC 4960 Appendix B computes it. The value is stored in the checksum field with its least
/// significant octet first.
pub fn crc32c(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78; // reflected 0x1EDC6F41
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
        }
        *slot = c;
    }
    let mut crc = !0u32;
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Where the SCTP packet is inside a frame, and what surrounds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SctpLocation {
    /// Octets in front of the IP header (link layer).
    pub link_len: usize,
    /// The IP header, copied (its length and checksum fields are fixed up on rebuild).
    pub ip_header: Vec<u8>,
    /// Whether the IP header is IPv6.
    pub v6: bool,
    /// The SCTP packet octets (common header and chunks).
    pub sctp: Vec<u8>,
    /// Source address, destination address (4 or 16 octets each).
    pub src: Vec<u8>,
    /// Destination address.
    pub dst: Vec<u8>,
}

fn link_header(link_type: u32, d: &[u8]) -> Option<usize> {
    match link_type {
        LINKTYPE_ETHERNET => {
            let mut p = 12;
            loop {
                let et = u16::from_be_bytes([*d.get(p)?, *d.get(p + 1)?]);
                match et {
                    0x8100 | 0x88A8 => p += 4,
                    0x0800 | 0x86DD => return Some(p + 2),
                    _ => return None,
                }
            }
        }
        LINKTYPE_SLL => d.get(16).map(|_| 16),
        LINKTYPE_SLL2 => d.get(20).map(|_| 20),
        LINKTYPE_RAW | 12 | 14 => Some(0),
        LINKTYPE_NULL | LINKTYPE_LOOP => d.get(4).map(|_| 4),
        _ => None,
    }
}

/// Finds an unfragmented SCTP packet in a frame, or `None` for anything else.
pub fn locate_sctp(link_type: u32, d: &[u8]) -> Option<SctpLocation> {
    let link_len = link_header(link_type, d)?;
    let ip = d.get(link_len..)?;
    match ip.first()? >> 4 {
        4 => {
            let ihl = usize::from(ip[0] & 15) * 4;
            let total = usize::from(u16::from_be_bytes([*ip.get(2)?, *ip.get(3)?]));
            if ihl < 20 || total < ihl || total > ip.len() || ip[9] != PROTO_SCTP {
                return None;
            }
            let frag = u16::from_be_bytes([ip[6], ip[7]]);
            if frag & 0x3FFF != 0 {
                return None; // fragmented IP is not reassembled
            }
            Some(SctpLocation {
                link_len,
                ip_header: ip[..ihl].to_vec(),
                v6: false,
                sctp: ip[ihl..total].to_vec(),
                src: ip[12..16].to_vec(),
                dst: ip[16..20].to_vec(),
            })
        }
        6 => {
            if ip.len() < 40 || ip[6] != PROTO_SCTP {
                return None;
            }
            let plen = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            if 40 + plen > ip.len() {
                return None;
            }
            Some(SctpLocation {
                link_len,
                ip_header: ip[..40].to_vec(),
                v6: true,
                sctp: ip[40..40 + plen].to_vec(),
                src: ip[8..24].to_vec(),
                dst: ip[24..40].to_vec(),
            })
        }
        _ => None,
    }
}

fn ipv4_checksum(h: &[u8]) -> u16 {
    let mut sum = 0u32;
    for (i, c) in h.chunks(2).enumerate() {
        if i == 5 {
            continue; // the checksum field
        }
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds the frame again with `sctp` as the SCTP packet: the link header of `original` is kept, the IP header gets the new length (and for
/// IPv4 the new checksum), and the SCTP checksum field is recomputed. Octets after the IP packet (Ethernet padding) are dropped.
pub fn rebuild(original: &[u8], loc: &SctpLocation, sctp: &[u8]) -> Vec<u8> {
    let mut out = original[..loc.link_len].to_vec();
    let mut ip = loc.ip_header.clone();
    if loc.v6 {
        ip[4..6].copy_from_slice(&(sctp.len() as u16).to_be_bytes());
    } else {
        let total = (ip.len() + sctp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        let c = ipv4_checksum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
    }
    out.extend_from_slice(&ip);
    let mut s = sctp.to_vec();
    set_checksum(&mut s);
    out.extend_from_slice(&s);
    out
}

/// Writes the CRC32c into the checksum field of an SCTP packet.
pub fn set_checksum(sctp: &mut [u8]) {
    if sctp.len() >= 12 {
        sctp[8..12].fill(0);
        let c = crc32c(sctp);
        sctp[8..12].copy_from_slice(&c.to_le_bytes());
    }
}

/// Whether the stored checksum of an SCTP packet is the CRC32c of the packet.
#[must_use = "a false result means the checksum is wrong; ignoring it skips the check"]
pub fn checksum_ok(sctp: &[u8]) -> bool {
    if sctp.len() < 12 {
        return false;
    }
    let mut c = sctp.to_vec();
    set_checksum(&mut c);
    c[8..12] == sctp[8..12]
}

/// SCTP DATA chunk flags (RFC 4960 §3.3.1).
pub const FLAG_END: u8 = 0x01;
/// First fragment.
pub const FLAG_BEGIN: u8 = 0x02;

/// A chunk of an SCTP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// Chunk type (0 = DATA).
    pub ty: u8,
    /// Chunk flags.
    pub flags: u8,
    /// The chunk value (without the 4-octet chunk header and without padding).
    pub value: Vec<u8>,
}

/// The fields of a DATA chunk value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChunk<'a> {
    /// Transmission sequence number.
    pub tsn: u32,
    /// Stream identifier.
    pub stream: u16,
    /// Stream sequence number.
    pub ssn: u16,
    /// Payload protocol identifier.
    pub ppid: u32,
    /// The user data fragment.
    pub data: &'a [u8],
}

impl Chunk {
    /// The DATA fields if this is a well-formed DATA chunk.
    pub fn as_data(&self) -> Option<DataChunk<'_>> {
        if self.ty != 0 || self.value.len() < 12 {
            return None;
        }
        let v = &self.value;
        Some(DataChunk {
            tsn: u32::from_be_bytes([v[0], v[1], v[2], v[3]]),
            stream: u16::from_be_bytes([v[4], v[5]]),
            ssn: u16::from_be_bytes([v[6], v[7]]),
            ppid: u32::from_be_bytes([v[8], v[9], v[10], v[11]]),
            data: &v[12..],
        })
    }

    /// Replaces the user data of a DATA chunk, keeping TSN, stream, SSN and PPID.
    pub fn set_data(&mut self, data: &[u8]) {
        self.value.truncate(12);
        self.value.extend_from_slice(data);
    }
}

/// The 12-octet common header and the chunks of an SCTP packet; `None` if the chunk framing is broken.
pub fn parse_chunks(sctp: &[u8]) -> Option<([u8; 12], Vec<Chunk>)> {
    if sctp.len() < 12 {
        return None;
    }
    let head: [u8; 12] = sctp[..12].try_into().ok()?;
    let mut chunks = Vec::new();
    let mut pos = 12;
    while pos < sctp.len() {
        if sctp.len() - pos < 4 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([sctp[pos + 2], sctp[pos + 3]]));
        if len < 4 || pos + len > sctp.len() {
            return None;
        }
        chunks.push(Chunk {
            ty: sctp[pos],
            flags: sctp[pos + 1],
            value: sctp[pos + 4..pos + len].to_vec(),
        });
        pos += len.div_ceil(4) * 4;
    }
    Some((head, chunks))
}

/// Serialises a common header and chunks (each padded to a multiple of four octets). The checksum field is left as in `head`.
pub fn build_chunks(head: &[u8; 12], chunks: &[Chunk]) -> Vec<u8> {
    let mut v = head.to_vec();
    for c in chunks {
        let len = 4 + c.value.len();
        v.push(c.ty);
        v.push(c.flags);
        v.extend_from_slice(&(len as u16).to_be_bytes());
        v.extend_from_slice(&c.value);
        v.resize(v.len() + (len.div_ceil(4) * 4 - len), 0);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_check_value() {
        // the standard check value of CRC-32C (iSCSI / SCTP): "123456789" -> E3069283
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[]), 0);
    }

    fn sample_chunks() -> (Vec<u8>, [u8; 12], Vec<Chunk>) {
        let head = [0x96, 0x4C, 0x96, 0x4C, 1, 2, 3, 4, 0, 0, 0, 0];
        let mut data = vec![0, 0, 0, 5, 0, 1, 0, 2, 0, 0, 0, 60];
        data.extend_from_slice(b"abcde");
        let chunks = vec![
            Chunk {
                ty: 3,
                flags: 0,
                value: vec![0, 0, 0, 1, 0, 0, 0, 100, 0, 0, 0, 0],
            },
            Chunk {
                ty: 0,
                flags: FLAG_BEGIN | FLAG_END,
                value: data,
            },
        ];
        (build_chunks(&head, &chunks), head, chunks)
    }

    #[test]
    fn chunks_round_trip_with_padding() {
        let (bytes, head, chunks) = sample_chunks();
        assert_eq!(bytes.len() % 4, 0);
        let (h, c) = parse_chunks(&bytes).unwrap();
        assert_eq!(h, head);
        assert_eq!(c, chunks);
        let d = c[1].as_data().unwrap();
        assert_eq!(
            (d.tsn, d.stream, d.ssn, d.ppid, d.data),
            (5, 1, 2, 60, &b"abcde"[..])
        );
        assert!(c[0].as_data().is_none());
        // broken framing
        assert!(parse_chunks(&bytes[..bytes.len() - 5]).is_none());
        let mut bad = bytes.clone();
        bad[12 + 3] = 2; // chunk length below 4
        assert!(parse_chunks(&bad).is_none());
    }

    #[test]
    fn checksum_set_and_verified() {
        let (mut bytes, _, _) = sample_chunks();
        assert!(!checksum_ok(&bytes));
        set_checksum(&mut bytes);
        assert!(checksum_ok(&bytes));
        bytes[20] ^= 1;
        assert!(!checksum_ok(&bytes));
    }

    #[test]
    fn rebuild_updates_lengths_and_checksums() {
        // Ethernet + IPv4 (20 octets) + a tiny SCTP packet, then rebuilt with a longer one and with trailing Ethernet padding
        let (sctp, _, _) = sample_chunks();
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&[0x08, 0x00]);
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 132, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        let total = (ip.len() + sctp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        let c = ipv4_checksum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&sctp);
        frame.extend_from_slice(&[0; 6]); // padding
        let loc = locate_sctp(LINKTYPE_ETHERNET, &frame).unwrap();
        assert_eq!(loc.sctp, sctp);
        assert_eq!(
            (loc.src.as_slice(), loc.dst.as_slice()),
            (&[10, 0, 0, 1][..], &[10, 0, 0, 2][..])
        );
        let mut longer = sctp.clone();
        longer.extend_from_slice(&[0; 8]);
        let out = rebuild(&frame, &loc, &longer);
        let again = locate_sctp(LINKTYPE_ETHERNET, &out).unwrap();
        assert_eq!(again.sctp.len(), longer.len());
        assert!(checksum_ok(&again.sctp));
        assert_eq!(
            ipv4_checksum(&again.ip_header),
            u16::from_be_bytes([again.ip_header[10], again.ip_header[11]])
        );
        assert_eq!(
            out.len(),
            14 + 20 + longer.len(),
            "Ethernet padding is dropped"
        );
    }

    #[test]
    fn ipv6_and_other_link_layers() {
        let (sctp, _, _) = sample_chunks();
        let mut ip6 = vec![0x60, 0, 0, 0, 0, 0, 132, 64];
        ip6.extend_from_slice(&[0xfe; 16]);
        ip6.extend_from_slice(&[0xfd; 16]);
        ip6[4..6].copy_from_slice(&(sctp.len() as u16).to_be_bytes());
        ip6.extend_from_slice(&sctp);
        let loc = locate_sctp(LINKTYPE_RAW, &ip6).unwrap();
        assert!(loc.v6);
        assert_eq!(loc.sctp, sctp);
        let out = rebuild(&ip6, &loc, &sctp);
        assert_eq!(&out[4..6], &(sctp.len() as u16).to_be_bytes());
        // Linux cooked
        let mut sll = vec![0u8; 14];
        sll.extend_from_slice(&[0x08, 0x00]);
        let mut ip4 = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 132, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        ];
        ip4[2..4].copy_from_slice(&((20 + sctp.len()) as u16).to_be_bytes());
        sll.extend_from_slice(&ip4);
        sll.extend_from_slice(&sctp);
        assert!(locate_sctp(LINKTYPE_SLL, &sll).is_some());
        // not SCTP, fragmented, wrong version, too short
        let mut tcp = sll.clone();
        tcp[16 + 9] = 6;
        assert!(locate_sctp(LINKTYPE_SLL, &tcp).is_none());
        let mut frag = sll.clone();
        frag[16 + 6] = 0x20;
        assert!(locate_sctp(LINKTYPE_SLL, &frag).is_none());
        assert!(locate_sctp(LINKTYPE_RAW, &[0x10, 0]).is_none());
        assert!(locate_sctp(LINKTYPE_ETHERNET, &[0; 10]).is_none());
        assert!(locate_sctp(999, &sll).is_none());
    }
}
