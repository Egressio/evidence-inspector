//! Strict streaming CSV parser with bounded logical records and fields.
//! No normalisation or spreadsheet interpretation. Consumers must treat rows
//! as provisional until the complete scan succeeds. Not a qualified release.
use zeroize::{Zeroize,Zeroizing};
use std::{
    collections::HashSet,
    fmt,
    io::{self, BufRead},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Delimiter {
    Comma,
    Semicolon,
}
impl Delimiter {
    fn byte(self) -> u8 {
        match self {
            Self::Comma => b',',
            Self::Semicolon => b';',
        }
    }

    fn alternative(self) -> u8 {
        match self {
            Self::Comma => b';',
            Self::Semicolon => b',',
        }
    }
}

// Provisional, deliberately fixed ceilings; qualify before production.
const MAX_ROW: usize = 1 << 20;
const MAX_FIELD: usize = 1 << 18;
const MAX_COLUMNS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Io,
    Utf8,
    Quote,
    Newline,
    RowLimit,
    FieldLimit,
    ColumnLimit,
    MissingHeader,
    EmptyHeader,
    DuplicateHeader,
    Shape,
    CounterOverflow,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CsvError {
    /// Logical nonblank record number, including the header.
    pub row: u64,
    /// Physical LF/CRLF line (1-based); start of record for shape/header errors.
    pub line: u64,
    /// CSV field number, not character offset.
    pub column: usize,
    pub kind: Kind,
    /// Safe I/O classification, never the underlying error text or path.
    pub io_kind: Option<io::ErrorKind>,
    pub os_error: Option<i32>,
}
impl CsvError {
    fn at(row: u64, line: u64, column: usize, kind: Kind) -> Self {
        Self {
            row,
            line,
            column,
            kind,
            io_kind: None,
            os_error: None,
        }
    }
}
impl fmt::Display for CsvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CSV record {}, physical line {}, field {}: {:?}",
            self.row, self.line, self.column, self.kind
        )?;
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
impl std::error::Error for CsvError {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    Bare,
    Quoted,
    Closed,
}

// No Debug: record contents must not be printed by diagnostics.
struct Record {
    fields: Zeroizing<Vec<String>>,
    number: u64,
    start_line: u64,
    alternative_unquoted: bool,
}
struct Reader<R> {
    input: R,
    delimiter: Delimiter,
    prefix: [u8; 3],
    prefix_len: usize,
    prefix_pos: usize,
    row: u64,
    line: u64,
    next_line: u64,
}
impl<R> Drop for Reader<R>{fn drop(&mut self){self.prefix.zeroize();}}
impl<R: BufRead> Reader<R> {
    fn error(&self, column: usize, kind: Kind) -> CsvError {
        CsvError::at(self.row, self.line, column, kind)
    }

    fn raw(&mut self, column: usize) -> Result<Option<u8>, CsvError> {
        loop {
            let byte = match self.input.fill_buf() {
                Ok(buf) => buf.first().copied(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let mut error = self.error(column, Kind::Io);
                    error.io_kind = Some(e.kind());
                    error.os_error = e.raw_os_error();
                    return Err(error);
                }
            };
            if byte.is_some() {
                self.input.consume(1);
            }
            return Ok(byte);
        }
    }

    fn new(input: R, delimiter: Delimiter) -> Result<Self, CsvError> {
        let mut r = Self {
            input,
            delimiter,
            prefix: [0; 3],
            prefix_len: 0,
            prefix_pos: 0,
            row: 1,
            line: 1,
            next_line: 1,
        };
        for i in 0..3 {
            match r.raw(1)? {
                Some(b) => {
                    r.prefix[i] = b;
                    r.prefix_len += 1;
                }
                None => break,
            }
        }
        if r.prefix == [0xef, 0xbb, 0xbf] && r.prefix_len == 3 {
            r.prefix_len = 0;
        }
        Ok(r)
    }

    fn byte(&mut self, column: usize) -> Result<Option<u8>, CsvError> {
        self.line = self.next_line;
        let byte = if self.prefix_pos < self.prefix_len {
            let b = self.prefix[self.prefix_pos];
            self.prefix_pos += 1;
            Some(b)
        } else {
            self.raw(column)?
        };
        if byte == Some(b'\n') {
            self.next_line = self
                .next_line
                .checked_add(1)
                .ok_or_else(|| self.error(column, Kind::CounterOverflow))?;
        }
        Ok(byte)
    }

    fn append(&self, field: &mut Vec<u8>, b: u8, column: usize) -> Result<(), CsvError> {
        if field.len() == MAX_FIELD {
            return Err(self.error(column, Kind::FieldLimit));
        }
        if field.len()==field.capacity(){
            let capacity=field.capacity().saturating_mul(2).max(64).min(MAX_FIELD);
            let mut next=Vec::with_capacity(capacity);
            next.extend_from_slice(field);
            let mut old=std::mem::replace(field,next);
            old.zeroize();
        }
        field.push(b);
        Ok(())
    }

    fn finish_field(&self, row: &mut Vec<String>, field: &mut Vec<u8>) -> Result<(), CsvError> {
        let column = row.len() + 1;
        if column > MAX_COLUMNS {
            return Err(self.error(column, Kind::ColumnLimit));
        }
        let value=String::from_utf8(std::mem::take(field)).map_err(|e|{
            let mut bytes=e.into_bytes();bytes.zeroize();self.error(column,Kind::Utf8)
        })?;
        row.push(value);
        Ok(())
    }

    fn record(&mut self) -> Result<Option<Record>, CsvError> {
        // Blank LF/CRLF records are skipped iteratively, never recursively.
        // Spaces, delimiters and quotes are actual CSV content.
        loop {
            let start_line = self.next_line;
            let mut state = State::Start;
            let mut fields = Zeroizing::new(Vec::new());
            let mut field = Zeroizing::new(Vec::new());
            let mut bytes = 0;
            let mut alternative_unquoted = false;
            let mut blank = false;
            loop {
                let c = fields.len() + 1;
                let Some(b) = self.byte(c)? else {
                    if bytes == 0 {
                        return Ok(None);
                    }
                    if state == State::Quoted {
                        return Err(self.error(c, Kind::Quote));
                    }
                    break;
                };
                bytes += 1;
                if bytes > MAX_ROW {
                    return Err(self.error(c, Kind::RowLimit));
                }
                if state == State::Quoted {
                    if b == b'"' {
                        state = State::Closed;
                    } else {
                        self.append(&mut field, b, c)?;
                    }
                } else if b == b'"' {
                    match state {
                        State::Start => state = State::Quoted,
                        State::Closed => {
                            self.append(&mut field, b, c)?;
                            state = State::Quoted;
                        }
                        _ => return Err(self.error(c, Kind::Quote)),
                    }
                } else if b == self.delimiter.byte() {
                    self.finish_field(&mut fields, &mut field)?;
                    if fields.len() == MAX_COLUMNS {
                        return Err(self.error(c + 1, Kind::ColumnLimit));
                    }
                    state = State::Start;
                } else if b == b'\n' {
                    blank = bytes == 1;
                    break;
                } else if b == b'\r' {
                    if self.byte(c)? != Some(b'\n') {
                        return Err(self.error(c, Kind::Newline));
                    }
                    if bytes == MAX_ROW {
                        return Err(self.error(c, Kind::RowLimit));
                    }
                    blank = bytes == 1;
                    break;
                } else {
                    if state == State::Closed {
                        return Err(self.error(c, Kind::Quote));
                    }
                    alternative_unquoted |= b == self.delimiter.alternative();
                    self.append(&mut field, b, c)?;
                    state = State::Bare;
                }
            }
            if blank {
                continue;
            }
            self.finish_field(&mut fields, &mut field)?;
            let number = self.row;
            self.row = self
                .row
                .checked_add(1)
                .ok_or_else(|| self.error(1, Kind::CounterOverflow))?;
            return Ok(Some(Record {
                fields,
                number,
                start_line,
                alternative_unquoted,
            }));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelimiterWarning {
    /// One-column input is legitimate, but the chosen delimiter is unproven.
    SingleColumn,
    /// Unquoted alternative delimiter in the one-column header or data.
    PossibleWrongDelimiter,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    pub rows: u64,
    pub columns: usize,
    pub delimiter_warning: Option<DelimiterWarning>,
}

/// The callback receives exact fields one logical nonblank record at a time.
/// The first nonblank record is the header (1). Do not commit any output
/// from callbacks until this function succeeds. This development version
/// wipes owned field buffers on a best-effort basis; callers still own
/// their input buffers and OS/compiler/library copies are not covered.
pub fn scan<R: BufRead>(
    input: R,
    delimiter: Delimiter,
    mut consume: impl FnMut(u64, &[String]),
) -> Result<Summary, CsvError> {
    match scan_checked(input, delimiter, |number, fields| {
        if number != 1 { consume(number, fields); }
        Ok::<(), std::convert::Infallible>(())
    }) {
        Ok(summary) => Ok(summary),
        Err(ScanError::Csv(e)) => Err(e),
        Err(ScanError::Consumer(never)) => match never {},
    }
}

#[derive(Debug)]
pub enum ScanError<E> {
    Csv(CsvError),
    Consumer(E),
}
impl<E> From<CsvError> for ScanError<E> {
    fn from(error: CsvError) -> Self { Self::Csv(error) }
}

/// Like scan, but delivers the validated header (record 1) and allows the
/// consumer to stop immediately with its own error. Callbacks are provisional.
pub fn scan_checked<R: BufRead, E>(
    input: R,
    delimiter: Delimiter,
    mut consume: impl FnMut(u64, &[String]) -> Result<(), E>,
) -> Result<Summary, ScanError<E>> {
    let mut r = Reader::new(input, delimiter)?;
    let header = r
        .record()?
        .ok_or_else(|| r.error(1, Kind::MissingHeader))?;
    let mut seen = HashSet::new();
    for (i, h) in header.fields.iter().enumerate() {
        let trimmed = h.trim();
        let kind = if trimmed.is_empty() {
            Some(Kind::EmptyHeader)
        } else if !seen.insert(trimmed) {
            Some(Kind::DuplicateHeader)
        } else {
            None
        };
        if let Some(kind) = kind {
            return Err(CsvError::at(
                header.number,
                header.start_line,
                i + 1,
                kind,
            ).into());
        }
    }
    drop(seen);
    let columns = header.fields.len();
    let mut alternative_unquoted = header.alternative_unquoted;
    consume(header.number, &header.fields).map_err(ScanError::Consumer)?;
    drop(header);
    let mut rows = 0u64;
    while let Some(record) = r.record()? {
        if record.fields.len() != columns {
            return Err(CsvError::at(
                record.number,
                record.start_line,
                record.fields.len().min(columns) + 1,
                Kind::Shape,
            ).into());
        }
        rows = rows.checked_add(1).ok_or_else(|| {
            CsvError::at(record.number, record.start_line, 1, Kind::CounterOverflow)
        })?;
        alternative_unquoted |= record.alternative_unquoted;
        consume(record.number, &record.fields).map_err(ScanError::Consumer)?;
    }
    let delimiter_warning = if columns != 1 {
        None
    } else if alternative_unquoted {
        Some(DelimiterWarning::PossibleWrongDelimiter)
    } else {
        Some(DelimiterWarning::SingleColumn)
    };
    Ok(Summary {
        rows,
        columns,
        delimiter_warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor, Read};

    fn summary(bytes: &[u8]) -> Result<Summary, CsvError> {
        scan(bytes, Delimiter::Comma, |_, _| {})
    }

    #[test]
    fn exact_bytes_bom_quotes_and_multiline() {
        let data = b"\xef\xbb\xbfid;email;note\r\n001;Jean.Dupont@x.fr;\"a\n\"\"b\"\"\"\r\n";
        let s = scan(
            BufReader::with_capacity(1, Cursor::new(data)),
            Delimiter::Semicolon,
            |row, fields| {
                assert_eq!(row, 2);
                assert_eq!(fields, ["001", "Jean.Dupont@x.fr", "a\n\"b\""]);
            },
        )
        .unwrap();
        assert_eq!(
            s,
            Summary {
                rows: 1,
                columns: 3,
                delimiter_warning: None,
            }
        );
    }

    #[test]
    fn invalid_inputs() {
        for (data, kind) in [
            (&b"a,a\n"[..], Kind::DuplicateHeader),
            (&b"a,a \n"[..], Kind::DuplicateHeader),
            (&b"a, \n"[..], Kind::EmptyHeader),
            (&b"a,b\n1\n"[..], Kind::Shape),
            (&b"a\n\"secret\"tail"[..], Kind::Quote),
            (&b"a\n\"secret"[..], Kind::Quote),
            (&b"a\n\xff"[..], Kind::Utf8),
            (&b"a\r"[..], Kind::Newline),
            (&b""[..], Kind::MissingHeader),
            (&b"\r\n\n"[..], Kind::MissingHeader),
        ] {
            let err = summary(data).unwrap_err();
            assert_eq!(err.kind, kind);
            assert!(!err.to_string().contains("secret"));
        }
    }

    #[test]
    fn limits() {
        let mut data = b"a\n".to_vec();
        data.extend(std::iter::repeat_n(b'x', MAX_FIELD + 1));
        assert_eq!(summary(&data).unwrap_err().kind, Kind::FieldLimit);
        let data = vec![b','; MAX_COLUMNS];
        assert_eq!(summary(&data).unwrap_err().kind, Kind::ColumnLimit);
        let mut data = b"a,b,c,d,e\n".to_vec();
        for _ in 0..5 {
            data.extend(std::iter::repeat_n(b'x', MAX_FIELD));
            data.push(b',');
        }
        assert_eq!(summary(&data).unwrap_err().kind, Kind::RowLimit);
    }

    #[test]
    fn blank_lines_and_explicit_empty_fields() {
        assert_eq!(summary(b"a\n1\n\n\n").unwrap().rows, 1);
        assert_eq!(summary(b"a,b\n1,2\n\n").unwrap().rows, 1);
        assert_eq!(summary(b"\n\r\na,b\r\n\r\n1,2\r\n\n").unwrap().rows, 1);
        assert_eq!(summary(b"a,b\n1,").unwrap().rows, 1);
        assert_eq!(summary(b"a\n\n").unwrap().rows, 0);
        assert_eq!(summary(b"a\n").unwrap().rows, 0);
        assert_eq!(summary(b"a\n\"\"\n \n").unwrap().rows, 2);
        assert_eq!(summary(b"a,b\n,\n").unwrap().rows, 1);
        let s = scan(&b"\na\n\n\"first\n\nlast\"\n"[..], Delimiter::Comma, |n, fields| {
            assert_eq!(n, 2);
            assert_eq!(fields, ["first\n\nlast"]);
        }).unwrap();
        assert_eq!(s.rows, 1);
        let mut many = vec![b'\n'; 100_000];
        many.extend_from_slice(b"a\n1");
        assert_eq!(summary(&many).unwrap().rows, 1);
    }

    #[test]
    fn delimiter_warning_is_not_a_rejection() {
        assert_eq!(summary(b"a;b\n1;2\n").unwrap().delimiter_warning,
            Some(DelimiterWarning::PossibleWrongDelimiter));
        assert_eq!(scan(&b"a,b\n1,2\n"[..], Delimiter::Semicolon, |_, _| {}).unwrap().delimiter_warning,
            Some(DelimiterWarning::PossibleWrongDelimiter));
        assert_eq!(summary(b"a\n1;2\n").unwrap().delimiter_warning,
            Some(DelimiterWarning::PossibleWrongDelimiter));
        assert_eq!(summary(b"\"a;b\"\n\"1;2\"\n").unwrap().delimiter_warning,
            Some(DelimiterWarning::SingleColumn));
        assert_eq!(summary(b"a\n1\n").unwrap().delimiter_warning, Some(DelimiterWarning::SingleColumn));
        assert_eq!(summary(b"a,b\n1,2\n").unwrap().delimiter_warning, None);
    }

    #[test]
    fn headers_are_trimmed_for_uniqueness_only() {
        assert_eq!(summary(b"a, a \n").unwrap_err().kind, Kind::DuplicateHeader);
        assert_eq!(summary(b"a,\xc2\xa0a\n").unwrap_err().kind, Kind::DuplicateHeader);
        assert_eq!(summary(b"a,A\n").unwrap().columns, 2);
        scan(&b" a ,b\n 001 , 002 \n"[..], Delimiter::Comma, |_, fields| {
            assert_eq!(fields, [" 001 ", " 002 "]);
        }).unwrap();
    }

    #[test]
    fn physical_lines_after_multiline_and_blank_records() {
        let err = summary(b"\na,b\r\n\"x\n\ny\",2\r\n\r\n3\r\n").unwrap_err();
        assert_eq!((err.row, err.line, err.column, err.kind), (3, 7, 2, Kind::Shape));
        let err = summary(b"a\n\"x\nz\"tail\n").unwrap_err();
        assert_eq!((err.row, err.line, err.kind), (2, 3, Kind::Quote));
        let err = summary(b"\n\"a\nx\",\"a\nx\"\n").unwrap_err();
        assert_eq!((err.row, err.line, err.kind), (1, 2, Kind::DuplicateHeader));
    }

    struct Faulty {
        inner: Cursor<Vec<u8>>,
        interrupt: bool,
        fail_at: Option<u64>,
    }
    impl Read for Faulty {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let available = self.fill_buf()?;
            let n = out.len().min(available.len());
            out[..n].copy_from_slice(&available[..n]);
            self.consume(n);
            Ok(n)
        }
    }
    impl BufRead for Faulty {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            if self.fail_at == Some(self.inner.position()) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "secret source path"));
            }
            self.inner.fill_buf()
        }
        fn consume(&mut self, n: usize) {
            self.inner.consume(n);
        }
    }

    #[test]
    fn interrupted_reads_retry_and_real_errors_are_redacted() {
        let input = |fail_at| Faulty {
            inner: Cursor::new(b"a\n\"x\ny\"\n".to_vec()),
            interrupt: false,
            fail_at,
        };
        assert_eq!(scan(input(None), Delimiter::Comma, |_, _| {}).unwrap().rows, 1);
        let err = scan(input(Some(5)), Delimiter::Comma, |_, _| {}).unwrap_err();
        assert_eq!((err.row, err.line, err.kind), (2, 3, Kind::Io));
        assert_eq!(err.io_kind, Some(io::ErrorKind::PermissionDenied));
        assert!(err.to_string().contains("PermissionDenied"));
        assert!(!err.to_string().contains("secret source path"));
    }
}
