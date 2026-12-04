//! Structural reader for the proposed EI-0 v1 binary envelope.
//!
//! This module does not authenticate anything. Its only output is untrusted
//! framed bytes. Do not use them as evidence until the signature, descriptor,
//! digest, recipient and payload checks have all succeeded. No disk extraction,
//! decompression, network or cryptography is performed here.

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
    manifest: u32,
    certificate: u32,
    chunks: u32,
    body: u32,
    total: u64,
}
const PROFILE: Limits = Limits {
    manifest: MAX_MANIFEST_BYTES,
    certificate: MAX_CERTIFICATE_BYTES,
    chunks: MAX_CHUNKS,
    body: MAX_BODY_BYTES,
    total: MAX_FILE_BYTES,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Io,
    Truncated,
    Magic,
    ManifestLength,
    CertificateLength,
    MetadataAscii,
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

/// Both byte slices are untrusted ASCII, not validated compact JWS objects.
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
/// seekable. At most one ciphertext body and the current metadata buffers
/// are allocated by the parser, not all included bodies. No preallocation
/// from an unchecked length, no successful partial return on errors.
pub fn read_untrusted<R: Read, V: FrameVisitor>(
    input: R,
    visitor: &mut V,
) -> Result<FrameSummary, FrameError> {
    parse(input, visitor, PROFILE)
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
                        return Err(self.error(Kind::Io));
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

    fn blob(&mut self, n: u32) -> Result<Vec<u8>, FrameError> {
        self.budget(u64::from(n))?;
        let n = usize::try_from(n).map_err(|_| self.error(Kind::Allocation))?;
        let mut out = Vec::new();
        out.try_reserve_exact(n).map_err(|_| self.error(Kind::Allocation))?;
        out.resize(n, 0);
        self.exact(&mut out)?;
        Ok(out)
    }

    fn metadata(&mut self, max: u32, kind: Kind) -> Result<Vec<u8>, FrameError> {
        let n = self.u32()?;
        if n == 0 || n > max {
            return Err(self.error(kind));
        }
        let bytes = self.blob(n)?;
        if !bytes.is_ascii() {
            return Err(self.error(Kind::MetadataAscii));
        }
        // Compact JWS syntax, canonical base64url and JSON are a later layer.
        Ok(bytes)
    }

    fn eof(&mut self) -> Result<(), FrameError> {
        let mut probe = [0];
        loop {
            match self.input.read(&mut probe) {
                Ok(0) => return Ok(()),
                Ok(_) => return Err(self.error(Kind::TrailingBytes)),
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
    if &magic != MAGIC {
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
    r.budget(u64::from(count) * (12 + u64::from(MIN_BODY_BYTES)))?;
    visitor.header(UntrustedHeader {
        manifest_jws: &manifest,
        certificate_jws: &cert,
        included_chunks: count,
    }).map_err(|_| r.error(Kind::ConsumerRejected))?;
    drop(manifest);
    drop(cert);

    let mut previous = 0;
    for i in 0..count {
        let sequence = r.u64()?;
        if sequence <= previous {
            return Err(r.error(Kind::ChunkSequence));
        }
        previous = sequence;
        let n = r.u32()?;
        if n < MIN_BODY_BYTES || n > limits.body {
            return Err(r.error(Kind::BodyLength));
        }
        let remaining = u64::from(count - i - 1) * (12 + u64::from(MIN_BODY_BYTES));
        r.budget(u64::from(n) + remaining)?;
        let body = r.blob(n)?;
        visitor.chunk(UntrustedChunk { sequence, body: &body })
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
        let mut b = frame(&[]);
        b[12] = 0xff;
        assert_eq!(error(&b), Kind::MetadataAscii);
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
}
