//! Explicit regular-file I/O for the local candidate workflow.
use std::{fs::{self,File,OpenOptions},io::{self,BufRead,Read},path::Path};
use zeroize::{Zeroize,Zeroizing};
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{Io,NotRegular,Limit}

pub fn open_regular(path:&Path)->Result<File,Error>{
    if !fs::symlink_metadata(path).map_err(|_|Error::Io)?.is_file(){return Err(Error::NotRegular);}
    let mut opts=OpenOptions::new();opts.read(true);
    #[cfg(unix)]{
        use nix::fcntl::OFlag;
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags((OFlag::O_NOFOLLOW|OFlag::O_NONBLOCK|OFlag::O_NOCTTY).bits());
    }
    let file=opts.open(path).map_err(|_|Error::Io)?;
    if !file.metadata().map_err(|_|Error::Io)?.is_file(){return Err(Error::NotRegular);}
    #[cfg(unix)]{
        use nix::fcntl::{FcntlArg,OFlag,fcntl};
        use std::os::fd::AsRawFd;
        let fd=file.as_raw_fd();
        let mut flags=loop{match fcntl(fd,FcntlArg::F_GETFL){
            Err(nix::errno::Errno::EINTR)=>continue,
            result=>break OFlag::from_bits_retain(result.map_err(|_|Error::Io)?),
        }};
        flags.remove(OFlag::O_NONBLOCK);
        loop{match fcntl(fd,FcntlArg::F_SETFL(flags)){
            Err(nix::errno::Errno::EINTR)=>continue,
            result=>{result.map_err(|_|Error::Io)?;break;}
        }}
    }
    Ok(file)
}

pub fn read_bounded(path:&Path,cap:usize)->Result<Vec<u8>,Error>{
    let file=open_regular(path)?;
    let len=file.metadata().map_err(|_|Error::Io)?.len();
    if len>cap as u64{return Err(Error::Limit);}
    let mut out=Vec::with_capacity(len as usize);
    let limit=(cap as u64).checked_add(1).ok_or(Error::Limit)?;
    file.take(limit).read_to_end(&mut out).map_err(|_|Error::Io)?;
    if out.len()>cap{return Err(Error::Limit);}
    Ok(out)
}

/// A fixed wiping read buffer. Bounds all physical CSV bytes, including
/// blank lines, and probes true EOF at the exact limit.
pub struct WipingReader<R>{
    input:R,buffer:Zeroizing<[u8;8192]>,pos:usize,end:usize,remaining:u64,
}
impl<R:Read> WipingReader<R>{
    pub fn new(input:R,limit:u64)->Self{
        Self{input,buffer:Zeroizing::new([0;8192]),pos:0,end:0,remaining:limit}
    }
}
impl<R:Read> BufRead for WipingReader<R>{
    fn fill_buf(&mut self)->io::Result<&[u8]>{
        if self.pos==self.end{
            self.buffer.zeroize();self.pos=0;self.end=0;
            if self.remaining==0{
                let mut probe=Zeroizing::new([0u8;1]);
                if self.input.read(&mut probe[..])?!=0{return Err(io::ErrorKind::FileTooLarge.into());}
                return Ok(&[]);
            }
            let n=self.buffer.len().min(self.remaining.min(usize::MAX as u64) as usize);
            let got=self.input.read(&mut self.buffer[..n])?;
            if got>n{return Err(io::ErrorKind::InvalidData.into());}
            self.end=got;self.remaining-=got as u64;
        }
        Ok(&self.buffer[self.pos..self.end])
    }
    fn consume(&mut self,n:usize){
        let end=self.pos+n.min(self.end-self.pos);
        self.buffer[self.pos..end].zeroize();self.pos=end;
    }
}
impl<R:Read> Read for WipingReader<R>{
    fn read(&mut self,out:&mut[u8])->io::Result<usize>{
        if out.is_empty(){return Ok(0);}
        let b=self.fill_buf()?;
        let n=out.len().min(b.len());
        out[..n].copy_from_slice(&b[..n]);self.consume(n);Ok(n)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn exact_cap_and_extra_byte(){
        let mut r=WipingReader::new(b"abc".as_slice(),3);
        let mut out=Vec::new();r.read_to_end(&mut out).unwrap();assert_eq!(out,b"abc");
        let mut r=WipingReader::new(b"abcd".as_slice(),3);
        out.clear();assert!(r.read_to_end(&mut out).is_err());assert_eq!(out,b"abc");
    }
    #[test]fn bounded_regular_file_and_nonregular_rejection(){
        let dir=std::env::temp_dir().join(format!("ei-files-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&dir).unwrap();
        let regular=dir.join("regular");fs::write(&regular,b"abc").unwrap();
        assert_eq!(read_bounded(&regular,3).unwrap(),b"abc");
        assert_eq!(read_bounded(&regular,2).err(),Some(Error::Limit));
        assert_eq!(open_regular(&dir).err(),Some(Error::NotRegular));
        #[cfg(unix)]{
            let link=dir.join("link");std::os::unix::fs::symlink(&regular,&link).unwrap();
            assert_eq!(open_regular(&link).err(),Some(Error::NotRegular));
            let fifo=dir.join("fifo");nix::unistd::mkfifo(&fifo,nix::sys::stat::Mode::S_IRUSR).unwrap();
            assert_eq!(open_regular(&fifo).err(),Some(Error::NotRegular));
        }
        fs::remove_dir_all(dir).unwrap();
    }

}
