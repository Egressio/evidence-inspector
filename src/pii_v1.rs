//! Typed canonicalization only. No detector, registry or checksum validation.
//! SPDX-License-Identifier: Apache-2.0
//! Only the table-free canonicalizer from the reviewed private candidate.
use zeroize::Zeroizing;

pub const MAX_CANONICAL: usize = 254;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind { Email, Phone, Iban, Card }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CellError { Empty, Invalid }

/// Normalize a whole typed cell, without trying to establish that it is
/// an issued number or a valid account. Never trim, infer or extract a
/// substring. Scratch is wiped on drop; the caller owns its copies.
pub fn normalize_cell(kind:Kind,cell:&str,sink:impl FnOnce(&[u8]))->Result<(),CellError>{
    if cell.is_empty(){return Err(CellError::Empty);}
    if cell.len()>MAX_CANONICAL{return Err(CellError::Invalid);}
    let mut out=Zeroizing::new([0u8;MAX_CANONICAL]);
    let len=match kind {
        Kind::Email=>{
            let (local,domain)=cell.split_once('@').ok_or(CellError::Invalid)?;
            if local.is_empty() || domain.is_empty()
                || !local.bytes().all(|b|b.is_ascii_graphic() && b!=b'@')
                || !domain.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'.'|b'-')){
                return Err(CellError::Invalid);
            }
            out[..local.len()].copy_from_slice(local.as_bytes());
            out[local.len()]=b'@';
            for (dst,src) in out[local.len()+1..].iter_mut().zip(domain.bytes()){
                *dst=src.to_ascii_lowercase();
            }
            cell.len()
        }
        Kind::Phone|Kind::Card=>{
            let (prefix,body)=if kind==Kind::Phone {
                if let Some(rest)=cell.strip_prefix('+'){out[0]=b'+';(1,rest)}else{(0,cell)}
            }else{(0,cell)};
            let max=if kind==Kind::Phone{15}else{19};
            let mut n=prefix;
            let mut after_digit=false;
            for c in body.chars(){
                if c.is_ascii_digit(){
                    if n-prefix==max{return Err(CellError::Invalid);}
                    out[n]=c as u8;n+=1;after_digit=true;
                }else if after_digit && (matches!(c,' '|'\u{a0}'|'\u{202f}'|'-') || kind==Kind::Phone && c=='.'){
                    after_digit=false;
                }else{return Err(CellError::Invalid);}
            }
            if !after_digit{return Err(CellError::Invalid);}
            n
        }
        Kind::Iban=>{
            let mut n=0;
            let mut after_char=false;
            for b in cell.bytes(){
                if b.is_ascii_alphanumeric(){
                    if n==34{return Err(CellError::Invalid);}
                    out[n]=b.to_ascii_uppercase();n+=1;after_char=true;
                }else if b==b' ' && after_char{after_char=false;}
                else{return Err(CellError::Invalid);}
            }
            if !after_char{return Err(CellError::Invalid);}
            n
        }
    };
    sink(&out[..len]);Ok(())
}

use crate::candidate_matching::{InvalidCell, Normalizer, Profile, is_pii_v1};

/// Exact version adapter; no detector validation and no implicit repair.
pub struct PiiV1Normalizer;
impl Normalizer for PiiV1Normalizer {
    fn supports(&self, profile:Profile<'_>)->bool { is_pii_v1(profile) }
    fn normalize(&self,profile:Profile<'_>,cell:&str,out:&mut[u8;MAX_CANONICAL])->Result<usize,InvalidCell>{
        use zeroize::Zeroize;
        out.zeroize();
        if !self.supports(profile){return Err(InvalidCell);}
        let kind=match profile.kind {
            crate::demo_reconciliation::Kind::Email=>Kind::Email,
            crate::demo_reconciliation::Kind::Phone=>Kind::Phone,
            crate::demo_reconciliation::Kind::Iban=>Kind::Iban,
            crate::demo_reconciliation::Kind::Card=>Kind::Card,
        };
        let mut len=0;
        normalize_cell(kind,cell,|bytes|{len=bytes.len();out[..len].copy_from_slice(bytes);})
            .map_err(|_|InvalidCell)?;
        Ok(len)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::candidate_matching::{PII_V1, PII_V1_HASH};
    fn canonical(kind:Kind,s:&str)->Result<Vec<u8>,CellError>{
        let mut out=Vec::new();normalize_cell(kind,s,|v|out.extend_from_slice(v))?;Ok(out)
    }
    #[test]
    fn exact_typed_transformations_and_no_registry_validation(){
        assert_eq!(canonical(Kind::Email,"Case@EXAMPLE.INVALID").unwrap(),b"Case@example.invalid");
        assert_eq!(canonical(Kind::Phone,"+999 1234\u{202f}5678").unwrap(),b"+99912345678");
        assert_eq!(canonical(Kind::Phone,"00-99-123").unwrap(),b"0099123");
        assert_eq!(canonical(Kind::Iban,"zz00 ab12").unwrap(),b"ZZ00AB12");
        assert_eq!(canonical(Kind::Card,"1111-1112").unwrap(),b"11111112");
        for (k,s) in [(Kind::Email," a@b.invalid"),(Kind::Email,"a@b@c"),(Kind::Phone,"12  34"),(Kind::Card,"+12"),(Kind::Card,"12.34"),(Kind::Iban,"AB12\t34"),(Kind::Iban,"AB12 ")]{
            let mut called=false;assert_eq!(normalize_cell(k,s,|_|called=true),Err(CellError::Invalid));assert!(!called);
        }
        let p=Profile{detector:PII_V1,normalization:PII_V1,hash:PII_V1_HASH,kind:crate::demo_reconciliation::Kind::Phone};
        let mut out=[0x55;254];
        assert_eq!(PiiV1Normalizer.normalize(Profile{hash:"blake3",..p},"123",&mut out),Err(InvalidCell));
        assert_eq!(out,[0;254]);
        assert_eq!(PiiV1Normalizer.normalize(p,"+001-23",&mut out),Ok(6));
        assert_eq!(&out[..6],b"+00123");
        assert!(out[6..].iter().all(|&b|b==0));
    }
    #[test]
    fn bounds_and_idempotence(){
        for (k,s) in [(Kind::Phone,"+123456789012345"),(Kind::Card,"1234567890123456789"),(Kind::Iban,"ab12345678901234567890123456789012")]{
            let v=canonical(k,s).unwrap();assert_eq!(canonical(k,std::str::from_utf8(&v).unwrap()).unwrap(),v);
        }
        for (k,s) in [(Kind::Phone,"1234567890123456"),(Kind::Card,"12345678901234567890"),(Kind::Iban,"AB123456789012345678901234567890123")]{
            assert_eq!(canonical(k,s),Err(CellError::Invalid));
        }
    }
}
