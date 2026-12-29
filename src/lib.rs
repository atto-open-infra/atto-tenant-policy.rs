//! Exact Java TenantGrant v1 parser. No deserialized input constitutes authorization.
use sha2::{Digest, Sha256};
pub const PREFIX: &[u8] = b"atto.tenant-execution-grant.v1\0";
#[derive(Debug, PartialEq)]
pub struct Request<'a> {
    pub tenant: &'a str,
    pub domain: &'a str,
    pub incarnation: u64,
    pub revision: u64,
    pub policy: &'a str,
    pub artifact: &'a str,
    pub epoch: u64,
    pub topology: &'a str,
    pub nanos: u64,
    pub fingerprint: String,
}
fn number(s: &mut &[u8]) -> Option<u64> {
    let n = u64::from_be_bytes(s.split_off(..8)?.try_into().ok()?);
    (n > 0 && n <= i64::MAX as u64).then_some(n)
}
fn field<'a>(s: &mut &'a [u8]) -> Option<&'a str> {
    let n = u32::from_be_bytes(s.split_off(..4)?.try_into().ok()?) as usize;
    let v = std::str::from_utf8(s.split_off(..n)?).ok()?;
    (!v.trim().is_empty() && v.encode_utf16().count() <= 1024 && !v.chars().any(char::is_control))
        .then_some(v)
}
pub fn parse(bytes: &[u8]) -> Option<Request<'_>> {
    if bytes.len() > 16384 {
        return None;
    }
    let body = bytes.strip_prefix(PREFIX)?.get(32..)?;
    let mut s = body;
    let req = Request {
        tenant: field(&mut s)?,
        domain: field(&mut s)?,
        incarnation: number(&mut s)?,
        revision: number(&mut s)?,
        policy: field(&mut s)?,
        artifact: field(&mut s)?,
        epoch: number(&mut s)?,
        topology: field(&mut s)?,
        nanos: number(&mut s)?,
        fingerprint: format!("{:x}", Sha256::digest(body)),
    };
    if !s.is_empty()
        || !matches!(
            req.topology,
            "shared_process" | "separate_process" | "dedicated_vm" | "dedicated_host"
        )
    {
        return None;
    }
    for d in [req.policy, req.artifact] {
        if d.len() != 64
            || !d
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return None;
        }
    }
    Some(req)
}
