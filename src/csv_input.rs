//! Strict streaming CSV parser with bounded logical records and fields.
//! No normalisation or spreadsheet interpretation. Consumers must treat rows
//! as provisional until the complete scan succeeds. Not a qualified release.
use std::{fmt, io::BufRead};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Delimiter { Comma, Semicolon }
impl Delimiter {
    fn byte(self) -> u8 { match self { Self::Comma => b',', Self::Semicolon => b';' } }
}

// Provisional, deliberately fixed ceilings; qualify before production.
const MAX_ROW: usize = 1 << 20;
const MAX_FIELD: usize = 1 << 18;
const MAX_COLUMNS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind { Io, Utf8, Quote, Newline, RowLimit, FieldLimit, ColumnLimit,
    MissingHeader, EmptyHeader, DuplicateHeader, Shape, CounterOverflow }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CsvError { pub row: u64, pub column: usize, pub kind: Kind }
impl fmt::Display for CsvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CSV record {}, column {}: {:?}", self.row, self.column, self.kind)
    }
}
impl std::error::Error for CsvError {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State { Start, Bare, Quoted, Closed }

struct Reader<R> { input: R, delimiter: u8, prefix: [u8; 3], prefix_len: usize,
    prefix_pos: usize, row: u64 }
impl<R: BufRead> Reader<R> {
    fn error(&self, column: usize, kind: Kind) -> CsvError {
        CsvError { row: self.row, column, kind }
    }
    fn raw(&mut self, column: usize) -> Result<Option<u8>, CsvError> {
        let error = self.error(column, Kind::Io);
        let byte = self.input.fill_buf().map_err(|_| error)?.first().copied();
        if byte.is_some() { self.input.consume(1); }
        Ok(byte)
    }
    fn new(input: R, delimiter: Delimiter) -> Result<Self, CsvError> {
        let mut r = Self { input, delimiter: delimiter.byte(), prefix: [0; 3],
            prefix_len: 0, prefix_pos: 0, row: 1 };
        for i in 0..3 {
            match r.raw(1)? { Some(b) => { r.prefix[i] = b; r.prefix_len += 1; }, None => break }
        }
        if r.prefix == [0xef, 0xbb, 0xbf] && r.prefix_len == 3 { r.prefix_len = 0; }
        Ok(r)
    }
    fn byte(&mut self, column: usize) -> Result<Option<u8>, CsvError> {
        if self.prefix_pos < self.prefix_len {
            let b = self.prefix[self.prefix_pos]; self.prefix_pos += 1; Ok(Some(b))
        } else { self.raw(column) }
    }
    fn append(&self, field: &mut Vec<u8>, b: u8, column: usize) -> Result<(), CsvError> {
        if field.len() == MAX_FIELD { return Err(self.error(column, Kind::FieldLimit)); }
        field.push(b); Ok(())
    }
    fn finish_field(&self, row: &mut Vec<String>, field: &mut Vec<u8>) -> Result<(), CsvError> {
        let column = row.len() + 1;
        if column > MAX_COLUMNS { return Err(self.error(column, Kind::ColumnLimit)); }
        row.push(String::from_utf8(std::mem::take(field)).map_err(|_| self.error(column, Kind::Utf8))?);
        Ok(())
    }
    fn record(&mut self) -> Result<Option<Vec<String>>, CsvError> {
        let mut state = State::Start;
        let mut fields = Vec::new(); let mut field = Vec::new(); let mut bytes = 0;
        loop {
            let c = fields.len() + 1;
            let Some(b) = self.byte(c)? else {
                if bytes == 0 { return Ok(None); }
                if state == State::Quoted { return Err(self.error(c, Kind::Quote)); }
                break;
            };
            bytes += 1;
            if bytes > MAX_ROW { return Err(self.error(c, Kind::RowLimit)); }
            if state == State::Quoted {
                if b == b'"' { state = State::Closed; } else { self.append(&mut field, b, c)?; }
            } else if b == b'"' {
                match state {
                    State::Start => state = State::Quoted,
                    State::Closed => { self.append(&mut field, b, c)?; state = State::Quoted; },
                    _ => return Err(self.error(c, Kind::Quote)),
                }
            } else if b == self.delimiter {
                self.finish_field(&mut fields, &mut field)?;
                if fields.len() == MAX_COLUMNS { return Err(self.error(c + 1, Kind::ColumnLimit)); }
                state = State::Start;
            } else if b == b'\n' { break; }
            else if b == b'\r' {
                if self.byte(c)? != Some(b'\n') { return Err(self.error(c, Kind::Newline)); }
                if bytes == MAX_ROW { return Err(self.error(c, Kind::RowLimit)); }
                break;
            } else {
                if state == State::Closed { return Err(self.error(c, Kind::Quote)); }
                self.append(&mut field, b, c)?; state = State::Bare;
            }
        }
        self.finish_field(&mut fields, &mut field)?;
        self.row = self.row.checked_add(1).ok_or_else(|| self.error(1, Kind::CounterOverflow))?;
        Ok(Some(fields))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Summary { pub rows: u64, pub columns: usize }

/// The callback receives exact fields one logical record at a time.
/// Do not commit any output from callbacks until this function succeeds.
/// This development version does not claim secret memory zeroisation.
pub fn scan<R: BufRead>(input: R, delimiter: Delimiter, mut consume: impl FnMut(u64, &[String])) -> Result<Summary, CsvError> {
    let mut r = Reader::new(input, delimiter)?;
    let header = r.record()?.ok_or(CsvError { row: 1, column: 1, kind: Kind::MissingHeader })?;
    for (i, h) in header.iter().enumerate() {
        let kind = if h.trim().is_empty() { Some(Kind::EmptyHeader) }
            else if header[..i].contains(h) { Some(Kind::DuplicateHeader) } else { None };
        if let Some(kind) = kind { return Err(CsvError { row: 1, column: i + 1, kind }); }
    }
    let columns = header.len(); drop(header);
    let mut rows = 0u64;
    while let Some(record) = r.record()? {
        let row = r.row - 1;
        if record.len() != columns { return Err(CsvError { row, column: record.len().min(columns) + 1, kind: Kind::Shape }); }
        rows = rows.checked_add(1).ok_or(CsvError { row, column: 1, kind: Kind::CounterOverflow })?;
        consume(row, &record);
    }
    Ok(Summary { rows, columns })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};
    fn summary(bytes: &[u8]) -> Result<Summary, CsvError> { scan(bytes, Delimiter::Comma, |_, _| {}) }
    #[test]
    fn exact_bytes_bom_quotes_and_multiline() {
        let data = b"\xef\xbb\xbfid;email;note\r\n001;Jean.Dupont@x.fr;\"a\n\"\"b\"\"\"\r\n";
        let s = scan(BufReader::with_capacity(1, Cursor::new(data)), Delimiter::Semicolon, |row, fields| {
            assert_eq!(row, 2); assert_eq!(fields, ["001", "Jean.Dupont@x.fr", "a\n\"b\""]);
        }).unwrap();
        assert_eq!(s, Summary { rows: 1, columns: 3 });
    }
    #[test]
    fn invalid_inputs() {
        for (data, kind) in [(&b"a,a\n"[..], Kind::DuplicateHeader), (&b"a, \n"[..], Kind::EmptyHeader),
            (&b"a,b\n1\n"[..], Kind::Shape), (&b"a\n\"secret\"tail"[..], Kind::Quote),
            (&b"a\n\"secret"[..], Kind::Quote), (&b"a\n\xff"[..], Kind::Utf8),
            (&b"a\r"[..], Kind::Newline), (&b""[..], Kind::MissingHeader)] {
            let err = summary(data).unwrap_err(); assert_eq!(err.kind, kind); assert!(!err.to_string().contains("secret"));
        }
    }
    #[test]
    fn limits() {
        let mut data = b"a\n".to_vec(); data.extend(std::iter::repeat_n(b'x', MAX_FIELD + 1));
        assert_eq!(summary(&data).unwrap_err().kind, Kind::FieldLimit);
        let data = vec![b','; MAX_COLUMNS]; assert_eq!(summary(&data).unwrap_err().kind, Kind::ColumnLimit);
        let mut data = b"a,b,c,d,e\n".to_vec();
        for _ in 0..5 { data.extend(std::iter::repeat_n(b'x', MAX_FIELD)); data.push(b','); }
        assert_eq!(summary(&data).unwrap_err().kind, Kind::RowLimit);
    }
    #[test]
    fn trailing_empty_and_eof() {
        assert_eq!(summary(b"a,b\n1,").unwrap().rows, 1);
        assert_eq!(summary(b"a\n\n").unwrap().rows, 1);
        assert_eq!(summary(b"a\n").unwrap().rows, 0);
    }
}
