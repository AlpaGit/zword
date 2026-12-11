//! The number of rows a PE32+ x64 file's headers declare for its exception
//! directory.
//!
//! The analyzer (which reader a function's exception metadata gets), the
//! store (which analyzer a saved graph is named with) and the sweep (which
//! profile a new plan gets) all ask this one question of the same bytes, so
//! they cannot disagree about an image.

use std::io::{Read, Seek, SeekFrom};

/// The size of data directory 3 (the exception directory) over the 12 bytes
/// of an AMD64 `RUNTIME_FUNCTION` row, read from the headers of a PE32+
/// file for machine `0x8664`. `None` for any other file and for headers
/// that end early; zero when the file declares no such directory.
///
/// Only the headers are read: what the directory holds, and whether it is
/// inside the file at all, is for the reader of its rows.
pub(crate) fn exception_directory_rows(file: &mut (impl Read + Seek)) -> Option<u64> {
    const SIGNATURE_AND_FILE_HEADER: usize = 24;
    // The optional header through its fourth data directory.
    const OPTIONAL: usize = 112 + 4 * 8;
    let mut dos = [0; 2];
    file.seek(SeekFrom::Start(0)).ok()?;
    file.read_exact(&mut dos).ok()?;
    let mut word = [0; 4];
    file.seek(SeekFrom::Start(0x3c)).ok()?;
    file.read_exact(&mut word).ok()?;
    let mut headers = [0; SIGNATURE_AND_FILE_HEADER + OPTIONAL];
    file.seek(SeekFrom::Start(u64::from(u32::from_le_bytes(word))))
        .ok()?;
    file.read_exact(&mut headers).ok()?;
    let u16_at = |at: usize| u16::from_le_bytes([headers[at], headers[at + 1]]);
    let u32_at = |at: usize| {
        u32::from_le_bytes([
            headers[at],
            headers[at + 1],
            headers[at + 2],
            headers[at + 3],
        ])
    };
    let optional = SIGNATURE_AND_FILE_HEADER;
    if &dos != b"MZ"
        || &headers[..4] != b"PE\0\0"
        || u16_at(4) != 0x8664
        || u16_at(optional) != 0x20b
    {
        return None;
    }
    // SizeOfOptionalHeader and NumberOfRvaAndSizes both have to reach the
    // directory for the image to declare it.
    if usize::from(u16_at(20)) < OPTIONAL || u32_at(optional + 108) < 4 {
        return Some(0);
    }
    Some(u64::from(u32_at(optional + 112 + 3 * 8 + 4)) / 12)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::exception_directory_rows;

    fn headers(machine: u16, magic: u16, directories: u32, size: u32) -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x80 + 24 + 240];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&magic.to_le_bytes());
        bytes[0x98 + 108..0x98 + 112].copy_from_slice(&directories.to_le_bytes());
        bytes[0x98 + 112 + 28..0x98 + 112 + 32].copy_from_slice(&size.to_le_bytes());
        bytes
    }

    #[test]
    fn the_headers_of_a_pe32_plus_x64_file_give_the_row_count() {
        let rows = |bytes: Vec<u8>| exception_directory_rows(&mut Cursor::new(bytes));
        assert_eq!(rows(headers(0x8664, 0x20b, 16, 12 * 70_000)), Some(70_000));
        assert_eq!(
            rows(headers(0x8664, 0x20b, 16, 12 * 70_000 + 11)),
            Some(70_000)
        );
        assert_eq!(rows(headers(0x8664, 0x20b, 16, 0)), Some(0));
        // Fewer than four data directories: the image declares none.
        assert_eq!(rows(headers(0x8664, 0x20b, 3, 12 * 70_000)), Some(0));
        // ARM64, PE32, no signature, truncated.
        assert_eq!(rows(headers(0xaa64, 0x20b, 16, 12 * 70_000)), None);
        assert_eq!(rows(headers(0x8664, 0x10b, 16, 12 * 70_000)), None);
        let mut unsigned = headers(0x8664, 0x20b, 16, 12 * 70_000);
        unsigned[0x80] = b'Q';
        assert_eq!(rows(unsigned), None);
        let mut short = headers(0x8664, 0x20b, 16, 12 * 70_000);
        short.truncate(0x80 + 24 + 100);
        assert_eq!(rows(short), None);
        assert_eq!(rows(Vec::new()), None);
    }
}
