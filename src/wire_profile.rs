//! Explicit caller-selected wire profiles. Never infer the suite from
//! untrusted bytes or try another profile after failure.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum WireProfile {
    /// Historical synthetic development only, not a production suite.
    ClassicalDraft,
    /// Proposed single hybrid production target; not qualified yet.
    XWingV2,
}
impl WireProfile {
    pub const fn name(self)->&'static str{
        match self{Self::ClassicalDraft=>"egressio-evidence-v1",Self::XWingV2=>"egressio-evidence-v2"}
    }
    pub const fn magic(self)->&'static[u8;8]{
        match self{Self::ClassicalDraft=>b"EGRESS01",Self::XWingV2=>b"EGRESS02"}
    }
    pub const fn encapsulation_bytes(self)->usize{
        match self{Self::ClassicalDraft=>32,Self::XWingV2=>1120}
    }
    pub const fn overhead(self)->u32{self.encapsulation_bytes() as u32+16}
    pub const fn min_body(self)->u32{self.overhead()+1}
    pub const fn max_body(self)->u32{8*1024*1024+self.overhead()}
}
