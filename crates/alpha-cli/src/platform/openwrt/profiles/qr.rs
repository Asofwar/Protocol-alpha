//! Encode locally. The ASCII grid and packed bits contain the client's keys.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use base64::{engine::general_purpose::STANDARD, Engine};
use zeroize::Zeroizing;

const MAX_PROFILE: usize = 2953; // QR version 40, byte mode, error correction L.
const MAX_SIDE: usize = 177;
const MAX_ASCII: usize = MAX_SIDE * (2 * MAX_SIDE + 2); // Allow CRLF.

/// Return the base64 bitmap and side length. The TOML remains usable
/// when the encoder is missing or the profile cannot fit in a single QR.
pub(super) fn encode(profile: &str) -> Option<(Zeroizing<String>, usize)> {
    if profile.is_empty() || profile.len() > MAX_PROFILE {
        return None;
    }
    let mut child = Command::new("/usr/bin/qrencode")
        .args([
            "-8", "-t", "ASCII", "-l", "L", "-s", "1", "-m", "0", "-o", "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // Closing stdin signals EOF. Preserve every byte, including the final LF.
    let sent = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(profile.as_bytes()).is_ok());
    let mut ascii = Zeroizing::new(Vec::with_capacity(MAX_ASCII + 2));
    let read = child.stdout.take().and_then(|out| {
        out.take((MAX_ASCII + 1) as u64)
            .read_to_end(&mut ascii)
            .ok()
    });
    if !sent || read.is_none_or(|n| n > MAX_ASCII) {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    if !child.wait().ok()?.success() {
        return None;
    }
    pack(&ascii)
}

fn pack(ascii: &[u8]) -> Option<(Zeroizing<String>, usize)> {
    let rows = std::str::from_utf8(ascii).ok()?.lines();
    let side = rows.clone().count();
    if !(21..=MAX_SIDE).contains(&side) || !(side - 21).is_multiple_of(4) {
        return None;
    }
    let mut bits = Zeroizing::new(vec![0u8; (side * side).div_ceil(8)]);
    for (y, row) in rows.enumerate() {
        if row.len() != 2 * side {
            return None;
        }
        for (x, cell) in row.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let i = y * side + x;
            match cell {
                b"##" => *bits.get_mut(i / 8)? |= 0x80 >> (i % 8),
                b"  " => (),
                _ => return None,
            }
        }
    }
    Some((Zeroizing::new(STANDARD.encode(bits.as_slice())), side))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn square(n: usize) -> Vec<u8> {
        format!("{}\n", "  ".repeat(n)).repeat(n).into_bytes()
    }

    #[test]
    fn bits_continue_across_rows_and_pad_only_the_last_byte() {
        let mut ascii = square(21);
        for i in [0, 6, 7, 8, 20, 21, 440] {
            let offset = 2 * i + i / 21;
            ascii[offset..offset + 2].copy_from_slice(b"##");
        }
        let (data, side) = pack(&ascii).unwrap();
        let bytes = STANDARD.decode(data.as_bytes()).unwrap();
        assert_eq!(side, 21);
        assert_eq!(bytes.len(), 56);
        assert_eq!(&bytes[..3], &[0x83, 0x80, 0x0c]);
        assert!(bytes[3..55].iter().all(|&byte| byte == 0));
        assert_eq!(bytes[55], 0x80);
        assert_eq!(pack(&square(177)).unwrap().1, 177);
    }

    #[test]
    fn invalid_or_oversized_matrices_do_not_produce_codes() {
        for side in [0, 17, 22, 23, 181] {
            assert!(pack(&square(side)).is_none());
        }
        let mut ascii = square(21);
        ascii[0] = b'#';
        assert!(pack(&ascii).is_none());
        ascii[0] = b' ';
        ascii.remove(10);
        assert!(pack(&ascii).is_none());
        assert!(encode("").is_none());
        assert!(encode(&"x".repeat(2954)).is_none());
    }
}
