use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder};

pub const MAX_INSPECT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum Decompressed {
    Bytes(Vec<u8>),
    ExceededCap,
}

pub fn decode_bounded(encoding: Option<&str>, raw: &[u8], cap: usize) -> std::io::Result<Decompressed> {
    let enc = encoding
        .unwrap_or("identity")
        .trim()
        .to_ascii_lowercase();

    if enc.is_empty() || enc == "identity" {
        if raw.len() > cap {
            return Ok(Decompressed::ExceededCap);
        }
        return Ok(Decompressed::Bytes(raw.to_vec()));
    }

    if enc.contains("gzip") {
        return read_capped(GzDecoder::new(raw), cap);
    }
    if enc.contains("deflate") {
        return read_capped(DeflateDecoder::new(raw), cap);
    }
    if enc.contains("br") {
        return read_capped(brotli::Decompressor::new(raw, 4096), cap);
    }
    if enc.contains("zstd") {
        let dec = zstd::stream::Decoder::new(raw)?;
        return read_capped(dec, cap);
    }

    if raw.len() > cap {
        Ok(Decompressed::ExceededCap)
    } else {
        Ok(Decompressed::Bytes(raw.to_vec()))
    }
}

fn read_capped<R: Read>(mut reader: R, cap: usize) -> std::io::Result<Decompressed> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(Decompressed::Bytes(out));
        }
        if out.len() + n > cap {
            return Ok(Decompressed::ExceededCap);
        }
        out.extend_from_slice(&buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    #[test]
    fn gzip_decompression_enforces_4mb_cap() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        let big = vec![b'A'; 1024 * 1024];
        enc.write_all(&big).unwrap();
        let gz = enc.finish().unwrap();

        match decode_bounded(Some("gzip"), &gz, 512 * 1024).unwrap() {
            Decompressed::ExceededCap => {}
            Decompressed::Bytes(_) => panic!("expected cap trip"),
        }

        match decode_bounded(Some("gzip"), &gz, MAX_INSPECT_BYTES).unwrap() {
            Decompressed::Bytes(b) => assert_eq!(b.len(), 1024 * 1024),
            Decompressed::ExceededCap => panic!("unexpected cap trip"),
        }
    }
}
