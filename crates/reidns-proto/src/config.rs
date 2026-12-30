use crate::codec::LabelEncoding;
use crate::wire::Carrier;
use crate::{Error, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientUri {
    pub pubkey: [u8; 32],
    pub domains: Vec<String>,
    pub carrier: Option<Carrier>,
    pub encoding: LabelEncoding,
    pub mode: String,
    /// Optional 256-bit Pre-Shared Key (provides post-quantum confidentiality + probe auth).
    pub psk: Option<[u8; 32]>,
}

impl ClientUri {
    pub fn to_uri(&self) -> String {
        let pk = URL_SAFE_NO_PAD.encode(self.pubkey);
        let domains = self.domains.join(",");
        let carrier = self.carrier.map(Carrier::as_str).unwrap_or("auto");
        let ver = if self.psk.is_some() { 2 } else { 1 };
        let mut s = format!(
            "reidns://{pk}@{domains}?v={ver}&mode={}&carrier={carrier}&enc={}",
            self.mode,
            self.encoding.as_str()
        );
        if let Some(psk) = self.psk {
            s.push_str("&psk=");
            s.push_str(&URL_SAFE_NO_PAD.encode(psk));
        }
        s
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let rest = raw
            .trim()
            .strip_prefix("reidns://")
            .ok_or(Error::InvalidUri("missing reidns:// prefix"))?;
        let (auth, query) = match rest.split_once('?') {
            Some((a, q)) => (a, q),
            None => (rest, ""),
        };
        let (pk_b64, doms_raw) = auth
            .split_once('@')
            .ok_or(Error::InvalidUri("missing @ between pubkey and domains"))?;
        let pk_vec = URL_SAFE_NO_PAD
            .decode(pk_b64)
            .map_err(|_| Error::InvalidUri("invalid base64url pubkey"))?;
        let pubkey: [u8; 32] = pk_vec
            .try_into()
            .map_err(|_| Error::InvalidUri("pubkey must be 32 bytes"))?;
        let domains: Vec<String> = doms_raw
            .split(',')
            .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if domains.is_empty() {
            return Err(Error::InvalidUri("at least one domain required"));
        }

        let mut carrier = None;
        let mut encoding = LabelEncoding::Base36;
        let mut mode = "speed".to_string();
        let mut psk: Option<[u8; 32]> = None;
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "carrier" if v != "auto" => carrier = Carrier::parse(v),
                    "enc" => {
                        encoding = LabelEncoding::parse(v)
                            .ok_or(Error::InvalidUri("unknown encoding"))?;
                    }
                    "mode" => mode = v.to_ascii_lowercase(),
                    "psk" if !v.is_empty() => {
                        let decoded = URL_SAFE_NO_PAD
                            .decode(v)
                            .map_err(|_| Error::InvalidUri("invalid base64url psk"))?;
                        let arr: [u8; 32] = decoded
                            .try_into()
                            .map_err(|_| Error::InvalidUri("psk must be 32 bytes"))?;
                        psk = Some(arr);
                    }
                    _ => {}
                }
            }
        }
        Ok(Self {
            pubkey,
            domains,
            carrier,
            encoding,
            mode,
            psk,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_roundtrip() {
        let u = ClientUri {
            pubkey: [0x5Au8; 32],
            domains: vec!["t1.example.com".into(), "t2.example.com".into()],
            carrier: Some(Carrier::Svcb),
            encoding: LabelEncoding::Base36,
            mode: "speed".into(),
            psk: None,
        };
        let s = u.to_uri();
        assert_eq!(ClientUri::parse(&s).unwrap(), u);

        let u_psk = ClientUri {
            psk: Some([0xA5u8; 32]),
            ..u
        };
        let s_psk = u_psk.to_uri();
        assert!(s_psk.contains("&psk="));
        assert_eq!(ClientUri::parse(&s_psk).unwrap(), u_psk);
    }
}
