//! Structural reader for the proposed EI-0 v1 binary envelope.
//!
//! This module does not authenticate anything. Its only output is untrusted
//! framed bytes. Do not use them as evidence until the signature, descriptor,
//! digest, recipient and payload checks have all succeeded. No disk extraction,
//! decompression, network or cryptography is performed here.

use crate::wire_profile::WireProfile;
use std::{
    fmt,
    io::{self, Read},
};

pub const MAGIC: &[u8; 8] = b"EGRESS01";
pub const MAX_MANIFEST_BYTES: u32 = 4 * 1024 * 1024;
pub const MAX_CERTIFICATE_BYTES: u32 = 16 * 1024;
pub const MAX_CHUNKS: u32 = 2048;
pub const MIN_BODY_BYTES: u32 = 49;
pub const MAX_BODY_BYTES: u32 = 8 * 1024 * 1024 + 48;
pub const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;

// Private, reduced limits enable deterministic boundary tests without
// allocating a gigabyte. The public entry point always uses profile limits.
#[derive(Clone, Copy)]
struct Limits {
    magic: &'static [u8;8],
    min_body:u32,
    manifest: u32,
    certificate: u32,
    chunks: u32,
    body: u32,
    total: u64,
}
const PROFILE: Limits = Limits {
    magic: MAGIC,
    min_body:MIN_BODY_BYTES,
    manifest: MAX_MANIFEST_BYTES,
    certificate: MAX_CERTIFICATE_BYTES,
    chunks: MAX_CHUNKS,
    body: MAX_BODY_BYTES,
    total: MAX_FILE_BYTES,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Io,
    InvalidReadCount,
    Truncated,
    Magic,
    ManifestLength,
    CertificateLength,
    MetadataAlphabet,
    ChunkCount,
    ChunkSequence,
    BodyLength,
    FileLimit,
    Allocation,
    TrailingBytes,
    ConsumerRejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameError {
    pub kind: Kind,
    /// Number of bytes consumed before detection (not a file path).
    pub offset: u64,
    pub io_kind: Option<io::ErrorKind>,
    pub os_error: Option<i32>,
}
impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Evidence framing at byte {}: {:?}", self.offset, self.kind)?;
        if let Some(kind) = self.io_kind {
            write!(f, " ({kind:?}")?;
            if let Some(code) = self.os_error {
                write!(f, ", OS error {code}")?;
            }
            write!(f, ")")?;
        }
        Ok(())
    }
}
impl std::error::Error for FrameError {}

/// Both byte slices contain only untrusted base64url alphabet bytes or dots,
/// not validated compact JWS objects.
/// They are borrowed only during the callback; a caller must not treat this
/// as successful authentication.
pub struct UntrustedHeader<'a> {
    pub manifest_jws: &'a [u8],
    pub certificate_jws: &'a [u8],
    pub included_chunks: u32,
}

/// Untrusted ciphertext body, including encapsulation and AEAD tag.
/// No descriptor or cryptographic checks have been done.
pub struct UntrustedChunk<'a> {
    pub sequence: u64,
    pub body: &'a [u8],
}

/// Counts only. Structural completion is not an evidence verification result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameSummary {
    pub encoded_bytes: u64,
    pub included_chunks: u32,
}

/// Consumers may stop processing with a non-sensitive rejection. Callbacks
/// are provisional until read_untrusted returns successfully, and even then
/// cryptographic verification is still required. Do not commit any output
/// from callbacks. A consumer that retains copies must bound its own memory.
pub trait FrameVisitor {
    fn header(&mut self, header: UntrustedHeader<'_>) -> Result<(), Reject>;
    fn chunk(&mut self, chunk: UntrustedChunk<'_>) -> Result<(), Reject>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reject;

/// Read exactly one bounded frame and require EOF. The reader need not be
/// seekable. A single reusable ciphertext buffer grows only as required,
/// never beyond the body limit; the metadata buffers are released before
/// any bodies are read. No preallocation
/// from an unchecked length, no successful partial return on errors.
pub fn read_untrusted<R: Read, V: FrameVisitor>(
    input: R,
    visitor: &mut V,
) -> Result<FrameSummary, FrameError> {
    parse(input, visitor, PROFILE)
}

/// Explicit hybrid framing. No auto-detection or retry with EGRESS01.
pub fn read_hybrid_untrusted<R:Read,V:FrameVisitor>(input:R,visitor:&mut V)->Result<FrameSummary,FrameError>{
    let wire=WireProfile::XWingV2;
    parse(input,visitor,Limits{magic:wire.magic(),min_body:wire.min_body(),body:wire.max_body(),..PROFILE})
}

struct Reader<R> {
    input: R,
    offset: u64,
    limits: Limits,
}
impl<R: Read> Reader<R> {
    fn error(&self, kind: Kind) -> FrameError {
        FrameError {
            kind,
            offset: self.offset,
            io_kind: None,
            os_error: None,
        }
    }

    fn io_error(&self, e: io::Error) -> FrameError {
        let mut err = self.error(Kind::Io);
        err.io_kind = Some(e.kind());
        err.os_error = e.raw_os_error();
        err
    }

    fn budget(&self, n: u64) -> Result<(), FrameError> {
        if self.offset.checked_add(n).is_none_or(|end| end > self.limits.total) {
            return Err(self.error(Kind::FileLimit));
        }
        Ok(())
    }

    fn exact(&mut self, mut out: &mut [u8]) -> Result<(), FrameError> {
        self.budget(out.len() as u64)?;
        while !out.is_empty() {
            match self.input.read(out) {
                Ok(0) => return Err(self.error(Kind::Truncated)),
                Ok(n) => {
                    // Safe Read implementations return no more than out.len().
                    // Still reject a violating implementation before slicing.
                    if n > out.len() {
                        return Err(self.error(Kind::InvalidReadCount));
                    }
                    self.offset += n as u64;
                    out = &mut out[n..];
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(self.io_error(e)),
            }
        }
        Ok(())
    }

    fn u32(&mut self) -> Result<u32, FrameError> {
        let mut bytes = [0; 4];
        self.exact(&mut bytes)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, FrameError> {
        let mut bytes = [0; 8];
        self.exact(&mut bytes)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn read_blob_into<'a>(&mut self, n: u32, buffer: &'a mut Vec<u8>) -> Result<&'a [u8], FrameError> {
        self.budget(u64::from(n))?;
        let n = usize::try_from(n).map_err(|_| self.error(Kind::Allocation))?;
        // Keep initialized storage at its high-water length. Only growth
        // needs allocation/initialization; smaller bodies reuse the prefix.
        // Never expose the unused tail or an incomplete read to the visitor.
        if n > buffer.len() {
            buffer.try_reserve_exact(n - buffer.len())
                .map_err(|_| self.error(Kind::Allocation))?;
            buffer.resize(n, 0);
        }
        let body = &mut buffer[..n];
        self.exact(body)?;
        Ok(body)
    }

    fn blob(&mut self, n: u32) -> Result<Vec<u8>, FrameError> {
        let mut out = Vec::new();
        self.read_blob_into(n, &mut out)?;
        Ok(out)
    }

    fn metadata(&mut self, max: u32, kind: Kind) -> Result<Vec<u8>, FrameError> {
        let n = self.u32()?;
        if n == 0 || n > max {
            return Err(self.error(kind));
        }
        let bytes = self.blob(n)?;
        if !bytes.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            return Err(self.error(Kind::MetadataAlphabet));
        }
        // Segment count, nonempty segments, canonical base64url and JSON
        // remain the later compact JWS validation layer's responsibility.
        Ok(bytes)
    }

    fn eof(&mut self) -> Result<(), FrameError> {
        let mut probe = [0];
        loop {
            match self.input.read(&mut probe) {
                Ok(0) => return Ok(()),
                Ok(1) => return Err(self.error(Kind::TrailingBytes)),
                Ok(_) => return Err(self.error(Kind::InvalidReadCount)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(self.io_error(e)),
            }
        }
    }
}

fn parse<R: Read, V: FrameVisitor>(
    input: R,
    visitor: &mut V,
    limits: Limits,
) -> Result<FrameSummary, FrameError> {
    let mut r = Reader { input, offset: 0, limits };
    let mut magic = [0; 8];
    r.exact(&mut magic)?;
    if &magic != limits.magic {
        return Err(r.error(Kind::Magic));
    }
    let manifest = r.metadata(limits.manifest, Kind::ManifestLength)?;
    let cert = r.metadata(limits.certificate, Kind::CertificateLength)?;
    let count = r.u32()?;
    if count > limits.chunks {
        return Err(r.error(Kind::ChunkCount));
    }
    // Even the smallest possible remaining frames must fit. This is not a
    // substitute for checking each declared actual body length below.
    r.budget(u64::from(count) * (12 + u64::from(limits.min_body)))?;
    visitor.header(UntrustedHeader {
        manifest_jws: &manifest,
        certificate_jws: &cert,
        included_chunks: count,
    }).map_err(|_| r.error(Kind::ConsumerRejected))?;
    drop(manifest);
    drop(cert);

    let mut previous = 0;
    let mut buffer = Vec::new();
    for i in 0..count {
        let sequence = r.u64()?;
        if sequence <= previous {
            return Err(r.error(Kind::ChunkSequence));
        }
        previous = sequence;
        let n = r.u32()?;
        if n < limits.min_body || n > limits.body {
            return Err(r.error(Kind::BodyLength));
        }
        let remaining = u64::from(count - i - 1) * (12 + u64::from(limits.min_body));
        r.budget(u64::from(n) + remaining)?;
        let body = r.read_blob_into(n, &mut buffer)?;
        visitor.chunk(UntrustedChunk { sequence, body })
            .map_err(|_| r.error(Kind::ConsumerRejected))?;
    }
    // Probe EOF even at the exact byte cap; no trailing byte is accepted.
    r.eof()?;
    Ok(FrameSummary { encoded_bytes: r.offset, included_chunks: count })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    // Synthetic framing bytes, NOT a valid JWS, ciphertext or evidence.
    fn metadata() -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend_from_slice(&3u32.to_be_bytes());
        b.extend_from_slice(b"a.b");
        b.extend_from_slice(&3u32.to_be_bytes());
        b.extend_from_slice(b"c.d");
        b
    }
    fn frame(chunks: &[(u64, u32)]) -> Vec<u8> {
        let mut b = metadata();
        b.extend_from_slice(&(chunks.len() as u32).to_be_bytes());
        for &(seq, n) in chunks {
            b.extend_from_slice(&seq.to_be_bytes());
            b.extend_from_slice(&n.to_be_bytes());
            b.resize(b.len() + n as usize, 0xa5);
        }
        b
    }
    #[derive(Default)]
    struct Visitor {
        headers: u32,
        sequences: Vec<u64>,
        reject_header: bool,
        reject_chunk: bool,
    }
    impl FrameVisitor for Visitor {
        fn header(&mut self, h: UntrustedHeader<'_>) -> Result<(), Reject> {
            self.headers += 1;
            assert_eq!(h.manifest_jws, b"a.b");
            assert_eq!(h.certificate_jws, b"c.d");
            if self.reject_header { Err(Reject) } else { Ok(()) }
        }
        fn chunk(&mut self, c: UntrustedChunk<'_>) -> Result<(), Reject> {
            self.sequences.push(c.sequence);
            assert!(c.body.iter().all(|&b| b == 0xa5));
            if self.reject_chunk { Err(Reject) } else { Ok(()) }
        }
    }
    fn check(b: &[u8]) -> Result<FrameSummary, FrameError> {
        read_untrusted(b, &mut Visitor::default())
    }
    fn error(b: &[u8]) -> Kind {
        check(b).unwrap_err().kind
    }

    #[test]
    fn zero_chunks_and_noncontiguous_sequences() {
        for chunks in [&[][..], &[(1, 49), (7, 64), (u64::MAX, 49)][..]] {
            let b = frame(chunks);
            let mut v = Visitor::default();
            let s = read_untrusted(&b[..], &mut v).unwrap();
            assert_eq!(s.encoded_bytes, b.len() as u64);
            assert_eq!(s.included_chunks, chunks.len() as u32);
            assert_eq!(v.headers, 1);
            assert_eq!(v.sequences, chunks.iter().map(|x| x.0).collect::<Vec<_>>());
        }
    }

    #[test]
    fn every_truncation_and_trailing_byte_fails() {
        let mut b = frame(&[(1, 49), (2, 60)]);
        for n in 0..b.len() {
            assert_eq!(error(&b[..n]), Kind::Truncated, "prefix {n}");
        }
        b.push(0);
        assert_eq!(error(&b), Kind::TrailingBytes);
    }

    #[test]
    fn bad_magic_metadata_and_count() {
        let mut b = frame(&[]);
        b[0] = 0;
        assert_eq!(error(&b), Kind::Magic);
        for n in [0, MAX_MANIFEST_BYTES + 1, u32::MAX] {
            let mut b = MAGIC.to_vec();
            b.extend_from_slice(&n.to_be_bytes());
            assert_eq!(error(&b), Kind::ManifestLength);
        }
        // Both metadata fields reject ASCII controls, whitespace, padding,
        // standard-base64-only characters and non-ASCII bytes.
        for offset in [12, 19] {
            for byte in [0, b'\n', b'\r', b'\t', b' ', b'=', b'+', b'/', 0x7f, 0xff] {
                let mut b = frame(&[]);
                b[offset] = byte;
                assert_eq!(error(&b), Kind::MetadataAlphabet);
            }
        }
        for offset in [12, 19] {
            for byte in b"AZaz09-_" {
                let mut b = frame(&[]);
                b[offset] = *byte;
                struct Ignore;
                impl FrameVisitor for Ignore {
                    fn header(&mut self, _: UntrustedHeader<'_>) -> Result<(), Reject> { Ok(()) }
                    fn chunk(&mut self, _: UntrustedChunk<'_>) -> Result<(), Reject> { Ok(()) }
                }
                assert!(read_untrusted(&b[..], &mut Ignore).is_ok());
            }
        }
        for n in [0, MAX_CERTIFICATE_BYTES + 1, u32::MAX] {
            let mut b = metadata();
            b.truncate(15);
            b.extend_from_slice(&n.to_be_bytes());
            assert_eq!(error(&b), Kind::CertificateLength);
        }
        let mut b = metadata();
        b.extend_from_slice(&(MAX_CHUNKS + 1).to_be_bytes());
        assert_eq!(error(&b), Kind::ChunkCount);
    }

    #[test]
    fn sequence_and_body_bounds() {
        for chunks in [&[(0, 49)][..], &[(2, 49), (2, 49)][..], &[(2, 49), (1, 49)][..]] {
            assert_eq!(error(&frame(chunks)), Kind::ChunkSequence);
        }
        for n in [0, 48, MAX_BODY_BYTES + 1, u32::MAX] {
            let mut b = metadata();
            b.extend_from_slice(&1u32.to_be_bytes());
            b.extend_from_slice(&1u64.to_be_bytes());
            b.extend_from_slice(&n.to_be_bytes());
            // No body is supplied: limit must win before reading/allocating.
            assert_eq!(error(&b), Kind::BodyLength);
        }
        assert_eq!(check(&frame(&[(1, MAX_BODY_BYTES)])).unwrap().included_chunks, 1);
    }

    #[test]
    fn aggregate_cap_is_independent_and_checked_before_body() {
        let b = frame(&[(1, 49), (2, 80)]);
        let mut v = Visitor::default();
        let limits = Limits { total: b.len() as u64, ..PROFILE };
        assert!(parse(&b[..], &mut v, limits).is_ok());
        let mut v = Visitor::default();
        let limits = Limits { total: b.len() as u64 - 1, ..PROFILE };
        let e = parse(&b[..], &mut v, limits).unwrap_err();
        assert_eq!(e.kind, Kind::FileLimit);
        assert_eq!(e.offset, b.len() as u64 - 80);
        assert_eq!(v.sequences, [1]);
        let mut v = Visitor::default();
        let limits = Limits { total: 30, ..PROFILE };
        assert_eq!(parse(&b[..], &mut v, limits).unwrap_err().kind, Kind::FileLimit);
        assert_eq!(v.headers, 0);
    }

    struct Faulty {
        data: Cursor<Vec<u8>>,
        interrupted: bool,
        fail_at: Option<u64>,
    }
    impl Read for Faulty {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            if self.fail_at == Some(self.data.position()) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "private path"));
            }
            let n = out.len().min(1);
            self.data.read(&mut out[..n])
        }
    }

    #[test]
    fn short_reads_interrupts_and_safe_io_errors() {
        let input = |fail_at| Faulty {
            data: Cursor::new(frame(&[(1, 49)])),
            interrupted: false,
            fail_at,
        };
        assert!(read_untrusted(input(None), &mut Visitor::default()).is_ok());
        for offset in [2, 30, frame(&[(1, 49)]).len() as u64] {
            let e = read_untrusted(input(Some(offset)), &mut Visitor::default()).unwrap_err();
            assert_eq!(e.kind, Kind::Io);
            assert_eq!(e.offset, offset);
            assert_eq!(e.io_kind, Some(io::ErrorKind::PermissionDenied));
            assert!(!e.to_string().contains("private path"));
        }
    }

    #[test]
    fn visitor_can_stop_before_more_input() {
        let b = frame(&[(1, 49), (2, 49)]);
        let mut v = Visitor { reject_header: true, ..Visitor::default() };
        let e = read_untrusted(&b[..], &mut v).unwrap_err();
        assert_eq!(e.kind, Kind::ConsumerRejected);
        assert_eq!(e.offset, metadata().len() as u64 + 4);
        assert!(v.sequences.is_empty());
        let mut v = Visitor { reject_chunk: true, ..Visitor::default() };
        let e = read_untrusted(&b[..], &mut v).unwrap_err();
        assert_eq!(e.kind, Kind::ConsumerRejected);
        assert_eq!(v.sequences, [1]);
    }

    #[test]
    fn body_buffer_reuses_initialized_storage_without_exposing_tail() {
        struct Reuse {
            first: Option<usize>,
            seen: usize,
        }
        impl FrameVisitor for Reuse {
            fn header(&mut self, _: UntrustedHeader<'_>) -> Result<(), Reject> { Ok(()) }
            fn chunk(&mut self, c: UntrustedChunk<'_>) -> Result<(), Reject> {
                let expected = [128, 49, 96, 128][self.seen];
                assert_eq!(c.body.len(), expected);
                assert!(c.body.iter().all(|&b| b == self.seen as u8));
                let address = c.body.as_ptr() as usize;
                match self.first {
                    Some(first) => assert_eq!(address, first),
                    None => self.first = Some(address),
                }
                self.seen += 1;
                Ok(())
            }
        }
        let chunks = [(1, 128), (2, 49), (3, 96), (4, 128)];
        let mut b = frame(&chunks);
        let mut start = metadata().len() + 4;
        for (i, &(_, n)) in chunks.iter().enumerate() {
            start += 12;
            b[start..start + n as usize].fill(i as u8);
            start += n as usize;
        }
        let mut v = Reuse { first: None, seen: 0 };
        assert_eq!(read_untrusted(&b[..], &mut v).unwrap().included_chunks, 4);
        assert_eq!(v.seen, 4);
    }

    #[test]
    fn invalid_read_counts_have_a_distinct_error_including_eof_probe() {
        struct Overreports {
            data: Cursor<Vec<u8>>,
            fail_at: u64,
        }
        impl Read for Overreports {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if self.data.position() == self.fail_at {
                    return Ok(out.len() + 1);
                }
                self.data.read(out)
            }
        }
        let b = frame(&[(1, 49)]);
        for fail_at in [0, metadata().len() as u64 + 4 + 12, b.len() as u64] {
            let input = Overreports { data: Cursor::new(b.clone()), fail_at };
            let e = read_untrusted(input, &mut Visitor::default()).unwrap_err();
            assert_eq!(e.kind, Kind::InvalidReadCount);
            assert_eq!(e.offset, fail_at);
            assert_eq!(e.io_kind, None);
            assert_eq!(e.os_error, None);
        }
    }

    #[test]
    fn real_chunk_count_boundary() {
        let chunks: Vec<_> = (1..=u64::from(MAX_CHUNKS))
            .map(|seq| (seq, MIN_BODY_BYTES))
            .collect();
        let b = frame(&chunks);
        let s = check(&b).unwrap();
        assert_eq!(s.included_chunks, 2048);
        let mut b = metadata();
        b.extend_from_slice(&2049u32.to_be_bytes());
        let mut v = Visitor::default();
        assert_eq!(read_untrusted(&b[..], &mut v).unwrap_err().kind, Kind::ChunkCount);
        assert_eq!(v.headers, 0);
    }

    // Generates the actual 1-GiB stream incrementally. Only frame headers
    // and lengths are retained; body bytes are written into the parser's
    // bounded buffer. No large input allocation, disk file or fake budget.
    struct Generated {
        prefix: Cursor<Vec<u8>>,
        sizes: std::vec::IntoIter<u32>,
        sequence: u64,
        body_left: u32,
        encoded_read: u64,
    }
    impl Generated {
        fn new(sizes: Vec<u32>) -> Self {
            let mut prefix = metadata();
            prefix.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
            Self {
                prefix: Cursor::new(prefix),
                sizes: sizes.into_iter(),
                sequence: 0,
                body_left: 0,
                encoded_read: 0,
            }
        }
    }
    impl Read for Generated {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if out.is_empty() { return Ok(0); }
            loop {
                let n = self.prefix.read(out)?;
                if n != 0 {
                    self.encoded_read += n as u64;
                    return Ok(n);
                }
                if self.body_left != 0 {
                    let n = out.len().min(self.body_left as usize);
                    // Bulk copy keeps the real-size boundary test fast even
                    // with Rust 1.85's unoptimized debug slice fill.
                    static BLOCK: [u8; 64 * 1024] = [0xa5; 64 * 1024];
                    for part in out[..n].chunks_mut(BLOCK.len()) {
                        part.copy_from_slice(&BLOCK[..part.len()]);
                    }
                    self.body_left -= n as u32;
                    self.encoded_read += n as u64;
                    return Ok(n);
                }
                let Some(size) = self.sizes.next() else { return Ok(0); };
                self.sequence += 1;
                self.body_left = size;
                let mut header = self.sequence.to_be_bytes().to_vec();
                header.extend_from_slice(&size.to_be_bytes());
                self.prefix = Cursor::new(header);
            }
        }
    }

    #[test]
    fn real_aggregate_file_cap_and_one_byte_over() {
        struct Counts(u32);
        impl FrameVisitor for Counts {
            fn header(&mut self, _: UntrustedHeader<'_>) -> Result<(), Reject> { Ok(()) }
            fn chunk(&mut self, c: UntrustedChunk<'_>) -> Result<(), Reject> {
                self.0 += 1;
                assert_eq!(c.sequence, u64::from(self.0));
                assert_eq!(c.body.first(), Some(&0xa5));
                assert_eq!(c.body.last(), Some(&0xa5));
                Ok(())
            }
        }
        let total = 1_073_741_824u64;
        assert_eq!(MAX_FILE_BYTES, total);
        let count = 128u64;
        let prefix_bytes = metadata().len() as u64 + 4;
        let last = total - prefix_bytes - count * 12 - (count - 1) * u64::from(MAX_BODY_BYTES);
        assert!(last >= u64::from(MIN_BODY_BYTES) && last < u64::from(MAX_BODY_BYTES));
        let mut sizes = vec![MAX_BODY_BYTES; count as usize - 1];
        sizes.push(last as u32);
        let mut input = Generated::new(sizes.clone());
        let mut v = Counts(0);
        let s = read_untrusted(&mut input, &mut v).unwrap();
        assert_eq!(s.encoded_bytes, total);
        assert_eq!(input.encoded_read, total);
        assert_eq!(s.included_chunks, count as u32);
        assert_eq!(v.0, count as u32);

        *sizes.last_mut().unwrap() += 1;
        let mut input = Generated::new(sizes);
        let mut v = Counts(0);
        let e = read_untrusted(&mut input, &mut v).unwrap_err();
        assert_eq!(e.kind, Kind::FileLimit);
        assert_eq!(e.offset, total - last);
        assert_eq!(input.encoded_read, total - last);
        assert_eq!(v.0, count as u32 - 1);
        // The rejected final body's bytes were not read.
        assert_eq!(input.body_left, last as u32 + 1);
    }

    #[test]
    fn hybrid_exact_body_bounds_and_explicit_magic(){
        let w=WireProfile::XWingV2;
        for n in [w.min_body(),w.max_body()]{
            let mut b=frame(&[(1,n)]);b[..8].copy_from_slice(w.magic());
            assert_eq!(read_hybrid_untrusted(&b[..],&mut Visitor::default()).unwrap().included_chunks,1);
            assert_eq!(error(&b),Kind::Magic);
        }
        for n in [w.min_body()-1,w.max_body()+1]{
            let mut b=metadata();b[..8].copy_from_slice(w.magic());
            b.extend_from_slice(&1u32.to_be_bytes());b.extend_from_slice(&1u64.to_be_bytes());b.extend_from_slice(&n.to_be_bytes());
            assert_eq!(read_hybrid_untrusted(&b[..],&mut Visitor::default()).unwrap_err().kind,Kind::BodyLength);
        }
        let b=frame(&[(1,49)]);
        assert_eq!(read_hybrid_untrusted(&b[..],&mut Visitor::default()).unwrap_err().kind,Kind::Magic);
    }

}
