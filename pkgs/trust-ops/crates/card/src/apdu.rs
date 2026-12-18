// SPDX-License-Identifier: Apache-2.0
//! Short APDUs, command chaining and response chaining (ISO 7816-4).

use crate::{Error, Transport};

/// A chunk of command data per APDU.
const CHUNK: usize = 255;

/// Send one command and collect the whole answer.
///
/// Data over 255 bytes goes out as chained commands (class bit 0x10 on all but
/// the last). An answer with status `61xx` is read out with GET RESPONSE until
/// the card stops saying more is waiting. Returns the data when the final
/// status is `9000`.
pub(crate) fn send<T: Transport + ?Sized>(
    t: &mut T,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut chunks: Vec<&[u8]> = data.chunks(CHUNK).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let last = chunks.len() - 1;
    let mut reply = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let cla = if i == last { 0x00 } else { 0x10 };
        let mut apdu = vec![cla, ins, p1, p2];
        if !chunk.is_empty() {
            apdu.push(u8::try_from(chunk.len()).map_err(|_| Error::Invalid("chunk".into()))?);
            apdu.extend_from_slice(chunk);
        }
        apdu.push(0x00); // Le: as much as fits
        reply = t.transmit(&apdu)?;
        if i != last {
            let (_, sw) = split(&reply)?;
            if sw != 0x9000 {
                return Err(Error::Status(sw));
            }
        }
    }
    let mut out = Vec::new();
    loop {
        let (body, sw) = split(&reply)?;
        out.extend_from_slice(body);
        match sw {
            0x9000 => return Ok(out),
            sw if sw >> 8 == 0x61 => {
                reply = t.transmit(&[0x00, 0xC0, 0x00, 0x00, (sw & 0xFF) as u8])?;
            }
            sw => return Err(Error::Status(sw)),
        }
    }
}

/// Split a raw response into its data and its status word.
fn split(reply: &[u8]) -> Result<(&[u8], u16), Error> {
    match reply {
        [body @ .., sw1, sw2] => Ok((body, u16::from_be_bytes([*sw1, *sw2]))),
        _ => Err(Error::Protocol(
            "response shorter than a status word".into(),
        )),
    }
}

/// A BER length.
pub(crate) fn ber_len(n: usize) -> Vec<u8> {
    match n {
        0..=127 => vec![n as u8],
        128..=255 => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, (n & 0xFF) as u8],
    }
}

/// Read one BER TLV with a one-byte tag from the front of `buf`: returns
/// `(tag, value, rest)`.
pub(crate) fn tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    let bad = || Error::Protocol("malformed TLV".into());
    let (&tag, rest) = buf.split_first().ok_or_else(bad)?;
    let (&first, rest) = rest.split_first().ok_or_else(bad)?;
    let (len, rest) = match first {
        0..=127 => (usize::from(first), rest),
        0x81 => {
            let (&l, rest) = rest.split_first().ok_or_else(bad)?;
            (usize::from(l), rest)
        }
        0x82 => {
            let (l, rest) = rest.split_at_checked(2).ok_or_else(bad)?;
            (usize::from(u16::from_be_bytes([l[0], l[1]])), rest)
        }
        _ => return Err(bad()),
    };
    let (value, rest) = rest.split_at_checked(len).ok_or_else(bad)?;
    Ok((tag, value, rest))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn ber_lengths() {
        assert_eq!(ber_len(5), [5]);
        assert_eq!(ber_len(127), [127]);
        assert_eq!(ber_len(128), [0x81, 128]);
        assert_eq!(ber_len(255), [0x81, 255]);
        assert_eq!(ber_len(256), [0x82, 1, 0]);
        assert_eq!(ber_len(3052), [0x82, 0x0B, 0xEC]);
    }

    #[test]
    fn tlv_round_trip_and_truncation() {
        for n in [0usize, 1, 127, 128, 255, 256, 3052] {
            let value = vec![7u8; n];
            let mut enc = vec![0x53];
            enc.extend(ber_len(n));
            enc.extend(&value);
            enc.push(0xAA);
            let (tag, v, rest) = tlv(&enc).unwrap();
            assert_eq!((tag, v, rest), (0x53, value.as_slice(), &[0xAA][..]));
            // cut one byte out of the value: refused, not a short read
            assert!(tlv(&enc[..enc.len() - 2]).is_err());
        }
        assert!(tlv(&[]).is_err());
        assert!(tlv(&[0x53]).is_err());
        assert!(tlv(&[0x53, 0x83, 0, 0, 1]).is_err());
    }

    struct Script(Vec<(Vec<u8>, Vec<u8>)>);
    impl Transport for Script {
        fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Error> {
            let (want, reply) = self.0.remove(0);
            assert_eq!(apdu, want.as_slice(), "unexpected APDU");
            Ok(reply)
        }
    }

    #[test]
    fn long_commands_are_chained() {
        let data = vec![1u8; 600]; // 255 + 255 + 90
        let mut a = vec![0x10, 0xDB, 0x3F, 0xFF, 255];
        a.extend(&data[..255]);
        a.push(0);
        let mut b = vec![0x10, 0xDB, 0x3F, 0xFF, 255];
        b.extend(&data[255..510]);
        b.push(0);
        let mut c = vec![0x00, 0xDB, 0x3F, 0xFF, 90];
        c.extend(&data[510..]);
        c.push(0);
        let ok = vec![0x90, 0x00];
        let mut t = Script(vec![(a, ok.clone()), (b, ok.clone()), (c, ok)]);
        assert_eq!(send(&mut t, 0xDB, 0x3F, 0xFF, &data), Ok(vec![]));
        assert!(t.0.is_empty());
    }

    #[test]
    fn a_failed_chunk_stops_the_chain() {
        let data = vec![1u8; 300];
        let mut a = vec![0x10, 0xDB, 0x3F, 0xFF, 255];
        a.extend(&data[..255]);
        a.push(0);
        let mut t = Script(vec![(a, vec![0x69, 0x82])]);
        assert_eq!(
            send(&mut t, 0xDB, 0x3F, 0xFF, &data),
            Err(Error::Status(0x6982))
        );
    }

    #[test]
    fn long_answers_are_read_with_get_response() {
        let mut first = vec![1u8; 4];
        first.extend([0x61, 0x02]);
        let mut second = vec![2u8; 2];
        second.extend([0x90, 0x00]);
        let mut t = Script(vec![
            (vec![0x00, 0xCB, 0x3F, 0xFF, 0x00], first),
            (vec![0x00, 0xC0, 0x00, 0x00, 0x02], second),
        ]);
        assert_eq!(
            send(&mut t, 0xCB, 0x3F, 0xFF, &[]),
            Ok(vec![1, 1, 1, 1, 2, 2])
        );
    }

    #[test]
    fn a_status_only_reply_is_not_data() {
        let mut t = Script(vec![(vec![0x00, 0xA4, 0x04, 0x00, 0x00], vec![0x6A])]);
        assert!(matches!(
            send(&mut t, 0xA4, 0x04, 0x00, &[]),
            Err(Error::Protocol(_))
        ));
    }
}
