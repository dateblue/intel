//! SB-XHTTP CDN. Only the R5.2 native 1-RTT profile, no tickets or early data.
//! All cryptographic primitives are provided by upstream libraries.
use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::{aead, rand::{SecureRandom, SystemRandom}};
use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD as B64};
use blake3::hazmat::HasherExt;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ml_kem::{Decapsulate, Encapsulate, KeyExport, Seed, TryKeyInit as _,
    ml_kem_768::{DecapsulationKey, EncapsulationKey, Ciphertext}};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroizing, Zeroize};

const PREFIX: &str = "mlkem768x25519plus.native.1rtt.";
const EK: usize = 1184;
const CT: usize = 1088;
const TAG: usize = 16;
const X: usize = 32;
const RECORD: usize = 8192;
const INVALID: &str = "invalid authenticated data";

pub(crate) fn random<const N:usize>() -> Result<[u8;N]> {
    let mut bytes=[0;N];
    SystemRandom::new().fill(&mut bytes).map_err(|_|anyhow::anyhow!("system RNG unavailable"))?;
    Ok(bytes)
}
fn kem_pair() -> Result<DecapsulationKey> {
    let mut seed = random::<64>()?;
    let dk = DecapsulationKey::from_seed(Seed::from(seed));
    seed.zeroize();
    Ok(dk)
}
fn x_key() -> Result<StaticSecret> {
    let mut key=random::<32>()?;
    let private=StaticSecret::from(key);
    key.zeroize();
    Ok(private)
}
fn dh(sk:&StaticSecret, peer:&[u8]) -> Result<Zeroizing<[u8;32]>> {
    let data: [u8;32] = peer.try_into()?;
    ensure!(data[31] & 128 == 0,"noncanonical peer key");
    let result=sk.diffie_hellman(&PublicKey::from(data));
    ensure!(result.was_contributory(),"invalid peer key");
    Ok(Zeroizing::new(result.to_bytes()))
}
fn read_public(raw:&[u8]) -> Result<EncapsulationKey> {
    let mut key=ml_kem::Key::<EncapsulationKey>::default();
    ensure!(raw.len()==key.len(),"invalid ENC public key size");
    key.copy_from_slice(raw);
    EncapsulationKey::new(&key).map_err(|_|anyhow::anyhow!("invalid ENC public key"))
}
fn decap(sk:&DecapsulationKey, raw:&[u8]) -> Result<Zeroizing<[u8;32]>> {
    let mut ct=Ciphertext::default();
    ensure!(raw.len()==ct.len(),INVALID);
    ct.copy_from_slice(raw);
    let mut key=sk.decapsulate(&ct);
    let mut out=Zeroizing::new([0;32]);
    out.copy_from_slice(&key);
    key.as_mut_slice().zeroize();
    Ok(out)
}
fn split(spec:&str, n:usize) -> Result<(Zeroizing<Vec<u8>>,Zeroizing<[u8;32]>)> {
    ensure!(spec.len()<2048,"oversized ENC config");
    let (a,b)=spec.strip_prefix(PREFIX).and_then(|s|s.split_once('.')).context("expected mlkem768x25519plus.native.1rtt")?;
    let first=Zeroizing::new(B64.decode(a).context("ENC key encoding")?);
    let second=Zeroizing::new(B64.decode(b).context("ENC key encoding")?);
    ensure!(first.len()==n && second.len()==32,"invalid ENC key sizes");
    ensure!(first.iter().any(|&x|x!=0) && second.iter().any(|&x|x!=0),"empty ENC key");
    Ok((first,Zeroizing::new(second.as_slice().try_into()?)))
}

pub struct ClientKey { kem:EncapsulationKey, x:[u8;32] }
pub struct ServerKey { kem:DecapsulationKey, x:StaticSecret }
pub fn generate() -> Result<(String,String)> {
    let seed=Zeroizing::new(random::<64>()?);
    let x=x_key()?;
    let kem=DecapsulationKey::from_seed(Seed::from(*seed));
    let sk=format!("{PREFIX}{}.{}",B64.encode(&seed[..]),B64.encode(x.as_bytes()));
    let pk=format!("{PREFIX}{}.{}",B64.encode(kem.encapsulation_key().to_bytes().as_slice()),B64.encode(PublicKey::from(&x).as_bytes()));
    Ok((sk,pk))
}
impl ClientKey {
    pub fn parse(spec:&str)->Result<Self>{
        let (first,x)=split(spec,EK)?;
        Ok(Self{kem:read_public(&first)?,x:*x})
    }
}
impl ServerKey {
    pub fn parse(spec:&str)->Result<Self>{
        let (first,x)=split(spec,64)?;
        let mut seed=Seed::default();
        seed.copy_from_slice(&first);
        Ok(Self{kem:DecapsulationKey::from_seed(seed),x:StaticSecret::from(*x)})
    }
}

// The Go peer passes binary data as the BLAKE3 context. No UTF-8 conversion.
fn derive(context:&[u8], secret:&[u8])->Zeroizing<[u8;32]> {
    let ck=blake3::hazmat::hash_derive_key_context_bytes(context);
    let hash=blake3::Hasher::new_from_context_key(&ck).update(secret).finalize();
    Zeroizing::new(*hash.as_bytes())
}
fn mask(iv:&[u8;16],kem:&[u8], relay:&mut [u8])->Result<()> {
    let key=Zeroizing::new(blake3::derive_key("VLESS",kem));
    let mut ctr=ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&*key,iv)
        .map_err(|_|anyhow::anyhow!("ENC relay setup"))?;
    ctr.apply_keystream(relay);
    Ok(())
}
struct Cipher { key:aead::LessSafeKey, n:u64 }
impl Cipher {
    fn new(context:&[u8],secret:&[u8])->Result<Self>{
        let k=derive(context,secret);
        let key=aead::UnboundKey::new(&aead::AES_256_GCM,&*k).map_err(|_|anyhow::anyhow!("ENC key setup"))?;
        Ok(Self{key:aead::LessSafeKey::new(key),n:0})
    }
    fn next(&mut self)->Result<[u8;12]> {
        self.n=self.n.checked_add(1).context("ENC record limit")?;
        let mut nonce=[0;12];
        nonce[4..].copy_from_slice(&self.n.to_be_bytes());
        Ok(nonce)
    }
    fn seal_at(&self,n:[u8;12], mut buf:Vec<u8>, ad:&[u8])->Result<Vec<u8>> {
        let tag=self.key.seal_in_place_separate_tag(aead::Nonce::assume_unique_for_key(n),aead::Aad::from(ad),&mut buf)
            .map_err(|_|anyhow::anyhow!("ENC seal failed"))?;
        buf.extend_from_slice(tag.as_ref());
        Ok(buf)
    }
    fn open_at(&self,n:[u8;12], mut buf:Vec<u8>, ad:&[u8])->Result<Vec<u8>> {
        let len=self.key.open_in_place(aead::Nonce::assume_unique_for_key(n),aead::Aad::from(ad),&mut buf)
            .map_err(|_|anyhow::anyhow!(INVALID))?.len();
        buf.truncate(len);
        Ok(buf)
    }
    fn seal(&mut self,buf:Vec<u8>,ad:&[u8])->Result<Vec<u8>> {
        let n=self.next()?; self.seal_at(n,buf,ad)
    }
    fn open(&mut self,buf:Vec<u8>,ad:&[u8])->Result<Vec<u8>> {
        let n=self.next()?; self.open_at(n,buf,ad)
    }
    fn sized(&mut self,data:Vec<u8>)->Result<Vec<u8>>{
        let len=u16::try_from(data.len()+TAG)?;
        let mut out=self.seal(len.to_be_bytes().to_vec(),&[])?;
        out.extend(self.seal(data,&[])?);
        Ok(out)
    }
    async fn read_sized(&mut self,wire:&mut DuplexStream, expected:Option<usize>)->Result<Vec<u8>> {
        let l=self.open(take(wire,18).await?,&[])?;
        let size=u16::from_be_bytes(l.as_slice().try_into()?) as usize;
        ensure!(size>=TAG && expected.is_none_or(|n|size==n+TAG),INVALID);
        self.open(take(wire,size).await?,&[])
    }
}
async fn take<R:AsyncRead+Unpin>(reader:&mut R,n:usize)->Result<Vec<u8>> {
    let mut bytes=vec![0;n]; reader.read_exact(&mut bytes).await?; Ok(bytes)
}

pub(crate) struct Keys { tx:Cipher, rx:Cipher }
impl Keys {
    fn new(kem:&[u8],pfs:&[u8],x:&[u8],tx:&[u8],rx:&[u8])->Result<Self> {
        let mut combined=Zeroizing::new(Vec::with_capacity(96));
        for s in [kem,pfs,x] { combined.extend_from_slice(s); }
        Ok(Self{tx:Cipher::new(tx,&combined)?,rx:Cipher::new(rx,&combined)?})
    }
    pub(crate) async fn pump(self,wire:DuplexStream,plain:DuplexStream) -> Result<()> {
        let Self{mut tx,mut rx}=self;
        let (mut down,mut up)=tokio::io::split(wire);
        let (mut from,mut to)=tokio::io::split(plain);
        let sending=async move{
            let mut buf=Zeroizing::new(vec![0;RECORD]);
            loop {
                let n=from.read(&mut buf).await?;
                if n==0 { up.shutdown().await?;break }
                let len=((n+TAG) as u16).to_be_bytes();
                let header=[23,3,3,len[0],len[1]];
                let data=tx.seal(buf[..n].to_vec(),&header)?;
                let mut frame=Vec::with_capacity(data.len()+5);
                frame.extend_from_slice(&header);
                frame.extend(data);
                up.write_all(&frame).await?;
            }
            Ok::<_,anyhow::Error>(())
        };
        let receiving=async move{
            loop {
                let mut header=[0;5];
                if down.read(&mut header[..1]).await?==0 { to.shutdown().await?;break }
                down.read_exact(&mut header[1..]).await?;
                let n=u16::from_be_bytes([header[3],header[4]]) as usize;
                ensure!(header[..3]==[23,3,3] && (17..=16640).contains(&n),INVALID);
                let bytes=Zeroizing::new(rx.open(take(&mut down,n).await?,&header)?);
                to.write_all(&bytes).await?;
            }
            Ok::<_,anyhow::Error>(())
        };
        tokio::try_join!(sending,receiving)?;
        Ok(())
    }
}
impl ClientKey {
    pub(crate) async fn handshake(&self,wire:&mut DuplexStream)->Result<Keys> {
        let iv=random::<16>()?;
        let (ct,mut shared)=self.kem.encapsulate();
        let eph=x_key()?;
        let x=dh(&eph,&self.x)?;
        let mut hello=Vec::with_capacity(2600);
        hello.extend_from_slice(&iv);
        hello.extend_from_slice(&ct);
        hello.extend_from_slice(blake3::hash(&self.x).as_bytes());
        hello.extend_from_slice(PublicKey::from(&eph).as_bytes());
        mask(&iv,&shared,&mut hello[16+CT..])?;
        shared.as_mut_slice().zeroize();
        let mut cipher=Cipher::new(&iv,&*x)?;
        let kem=kem_pair()?;
        let pfs=x_key()?;
        let mut pubkey=kem.encapsulation_key().to_bytes().to_vec();
        pubkey.extend_from_slice(PublicKey::from(&pfs).as_bytes());
        hello.extend(cipher.sized(pubkey.clone())?);
        hello.extend(cipher.sized(random::<94>()?.to_vec())?);
        wire.write_all(&hello).await?;
        let reply=cipher.open_at([255;12],take(wire,CT+X+TAG).await?,&[])?;
        ensure!(reply.len()==CT+X,INVALID);
        let kem_secret=decap(&kem,&reply[..CT])?;
        let pfs_secret=dh(&pfs,&reply[CT..])?;
        let mut keys=Keys::new(&*kem_secret,&*pfs_secret,&*x,&pubkey,&reply)?;
        let ticket=keys.rx.open(take(wire,32).await?,&[])?;
        ensure!(ticket.len()==16,INVALID);
        keys.rx.read_sized(wire,None).await?;
        Ok(keys)
    }
}
impl ServerKey {
    pub(crate) async fn handshake(&self,wire:&mut DuplexStream)->Result<Keys> {
        let mut iv=[0;16]; wire.read_exact(&mut iv).await?;
        let kem=decap(&self.kem,&take(wire,CT).await?)?;
        let mut relay=take(wire,64).await?;
        mask(&iv,&*kem,&mut relay)?;
        let expected=blake3::hash(PublicKey::from(&self.x).as_bytes());
        ensure!(&relay[..X]==expected.as_bytes(),INVALID);
        let x=dh(&self.x,&relay[X..])?;
        let mut cipher=Cipher::new(&iv,&*x)?;
        let client=cipher.read_sized(wire,Some(EK+X)).await?;
        cipher.read_sized(wire,None).await?;
        let (ct,mut shared)=read_public(&client[..EK])?.encapsulate();
        let pfs=x_key()?;
        let pfs_secret=dh(&pfs,&client[EK..])?;
        let mut reply=ct.to_vec();
        reply.extend_from_slice(PublicKey::from(&pfs).as_bytes());
        let mut keys=Keys::new(&shared,&*pfs_secret,&*x,&reply,&client)?;
        shared.as_mut_slice().zeroize();
        let mut ticket=random::<16>()?;
        ticket[..2].fill(0);
        let mut data=cipher.seal_at([255;12],reply,&[])?;
        data.extend(keys.tx.seal(ticket.to_vec(),&[])?);
        data.extend(keys.tx.sized(random::<94>()?.to_vec())?);
        wire.write_all(&data).await?;
        Ok(keys)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn kdf_and_auth() {
        assert_eq!(*derive(b"VLESS",b"test"),blake3::derive_key("VLESS",b"test"));
        let mut a=Cipher::new(&[255,0,254],b"secret").unwrap();
        let mut b=Cipher::new(&[255,0,254],b"secret").unwrap();
        let mut sealed=a.seal(b"test".to_vec(),b"head").unwrap();
        sealed[0]^=1;
        assert!(b.open(sealed,b"head").is_err());
    }
    #[tokio::test]
    async fn paired_and_wrong_key() -> Result<()> {
        let (sk,pk)=generate()?;
        let cli=ClientKey::parse(&pk)?;
        let srv=ServerKey::parse(&sk)?;
        let (mut a,mut b)=tokio::io::duplex(8192);
        let (mut x,mut y)=tokio::try_join!(cli.handshake(&mut a),srv.handshake(&mut b))?;
        let data=x.tx.seal(b"hello".to_vec(),b"ad")?;
        assert_eq!(y.rx.open(data,b"ad")?,b"hello");
        let data=y.tx.seal(b"reply".to_vec(),b"ad")?;
        assert_eq!(x.rx.open(data,b"ad")?,b"reply");
        let bad=ServerKey::parse(&generate()?.0)?;
        let (mut a,mut b)=tokio::io::duplex(8192);
        assert!(tokio::try_join!(cli.handshake(&mut a),bad.handshake(&mut b)).is_err());
        Ok(())
    }
}
