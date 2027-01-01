//! Strict reading of tar entry headers.
//!
//! A tar header has room for text (owner names, a link target, spare bytes) that no reader of the
//! bundle shows and no signature covers, and there is one header per object. So strict mode accepts
//! only headers whose every field is empty or used. Every Akmon release writes headers like that, and
//! so does GNU tar with `--format=ustar --numeric-owner`.

use std::ops::Range;

use crate::BundleError;

/// The numeric fields: mode, uid, gid, size, mtime, checksum, and the device numbers.
const NUMBERS: [Range<usize>; 7] = [
    100..108,
    108..116,
    116..124,
    SIZE,
    136..148,
    148..156,
    329..345,
];
const SIZE: Range<usize> = 124..136;
const NAME: Range<usize> = 0..100;
const MAGIC: Range<usize> = 257..265;

/// Fields that no AGEF entry needs. In the GNU format the last one holds more times and sparse-file
/// data; in ustar it is the prefix of a name too long for the name field.
const UNUSED: [(Range<usize>, &str); 4] = [
    (157..257, "link name"),
    (265..297, "user name"),
    (297..329, "group name"),
    (345..512, "prefix or padding"),
];

/// Refuses a header with data that reading the entry does not take into account.
///
/// # Errors
///
/// Names the field that holds the data.
pub(crate) fn check_header(header: &[u8; 512]) -> Result<(), BundleError> {
    let refuse = |field: &str| {
        Err(BundleError::InvalidArchive(format!(
            "a tar entry header carries data in its {field} (not covered by the session head)"
        )))
    };
    let blank = |bytes: &[u8]| bytes.iter().all(|b| *b == 0);
    for (range, field) in UNUSED {
        if !blank(&header[range]) {
            return refuse(field);
        }
    }
    let after_name = header[NAME].iter().skip_while(|b| **b != 0);
    if after_name.copied().any(|b| b != 0) {
        return refuse("name field after the name");
    }
    if ![&b"ustar\x0000"[..], b"ustar  \0", &[0; 8]].contains(&&header[MAGIC]) {
        return refuse("format field");
    }
    for range in NUMBERS {
        // Sizes from 8 GiB are binary, marked by the top bit, and use the whole field.
        if range == SIZE && header[SIZE.start] & 0x80 != 0 {
            continue;
        }
        // The two device numbers are checked together, so a gap between numbers is fine.
        if !header[range]
            .iter()
            .all(|b| matches!(b, b'0'..=b'7' | b' ' | 0))
        {
            return refuse("numeric fields");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(mut header: tar::Header) -> [u8; 512] {
        header.set_size(5);
        header.set_mode(0o644);
        header.set_uid(501);
        header.set_mtime(1_767_225_600);
        header.set_cksum();
        *header.as_bytes()
    }

    #[test]
    fn t_every_byte_that_is_not_read_must_be_empty() {
        for clean in [
            tar::Header::new_gnu(),
            tar::Header::new_ustar(),
            tar::Header::new_old(),
        ] {
            let mut clean = header(clean);
            clean[..13].copy_from_slice(b"manifest.json");
            check_header(&clean).expect("ordinary header");
            // Everything but the name itself and the entry type, which the caller checks.
            for index in (14..156).chain(157..512) {
                let mut changed = clean;
                changed[index] = b'x';
                assert!(check_header(&changed).is_err(), "byte {index}");
            }
        }
        let mut large = header(tar::Header::new_gnu());
        large[SIZE].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0]);
        check_header(&large).expect("binary size");
    }
}
