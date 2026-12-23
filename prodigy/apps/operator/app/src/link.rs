//! The enrollment link an administrator shows as a QR code
//! (`mothershipEnrollmentLink` in prodigy/mothership/mothership.operator.devices.h).

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    pub cluster: [u8; 16],
    pub cluster_key: [u8; 32],
    pub id: [u8; 16],
    pub secret: [u8; 32],
    pub expires_at_ms: i64,
    pub name: String,
    pub addresses: String,
}

fn base64url<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    let (mut bits, mut count, mut at) = (0u32, 0u32, 0usize);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            *out.get_mut(at)? = (bits >> count) as u8;
            at += 1;
            bits &= (1 << count) - 1;
        }
    }
    (at == N && bits == 0).then_some(out)
}

fn base64url_text(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let bits = chunk.iter().enumerate().fold(0u32, |bits, (at, byte)| bits | u32::from(*byte) << (16 - 8 * at));
        for at in 0..=chunk.len() {
            out.push(char::from(LETTERS[(bits >> (18 - 6 * at)) as usize & 63]));
        }
    }
    out
}

impl Invitation {
    /// The link another device scans to join.
    pub fn link(&self) -> String {
        let mut name = String::new();
        for byte in self.name.bytes() {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                name.push(char::from(byte));
            } else {
                name.push_str(&format!("%{byte:02X}"));
            }
        }
        format!(
            "prodigy-enroll:?v=1&c={}&k={}&i={}&s={}&e={}&n={name}&a={}",
            base64url_text(&self.cluster),
            base64url_text(&self.cluster_key),
            base64url_text(&self.id),
            base64url_text(&self.secret),
            self.expires_at_ms,
            self.addresses.replace('[', "%5B").replace(']', "%5D")
        )
    }
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            out.push(u8::from_str_radix(text.get(at + 1..at + 3)?, 16).ok()?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    let name = String::from_utf8(out).ok()?;
    (!name.is_empty() && !name.chars().any(char::is_control)).then_some(name)
}

/// Reads a link, or `None` if it is not a complete version 1 invitation.
pub fn parse(link: &str) -> Option<Invitation> {
    let query = link.trim().strip_prefix("prodigy-enroll:?")?;
    let field = |name: &str| {
        let mut found = query
            .split('&')
            .filter_map(|part| part.split_once('='))
            .filter(|(key, _)| *key == name);
        let value = found.next()?.1;
        found.next().is_none().then_some(value)
    };
    let addresses = percent_decode(field("a")?)?;
    let numeric = |address: &str| address.parse::<std::net::SocketAddr>().is_ok();
    if field("v")? != "1" || !addresses.split(',').all(numeric) {
        return None;
    }
    Some(Invitation {
        cluster: base64url(field("c")?)?,
        cluster_key: base64url(field("k")?)?,
        id: base64url(field("i")?)?,
        secret: base64url(field("s")?)?,
        expires_at_ms: field("e")?.parse().ok()?,
        name: percent_decode(field("n")?)?,
        addresses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "prodigy-enroll:?v=1&c=AAECAwQFBgcICQoLDA0ODw&k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE&i=AAAAAAAAAAAAAAAAAAAAAg&s=__________________________________________8&e=1700000000000&n=My%20cluster&a=%5B2001:db8::1%5D:443,10.0.0.1:443";

    #[test]
    fn reads_every_field() {
        let link = parse(LINK).expect("a valid link");
        assert_eq!(link.cluster[15], 15);
        assert_eq!(link.cluster_key[31], 1);
        assert_eq!(link.id[15], 2);
        assert_eq!(link.expires_at_ms, 1_700_000_000_000);
        assert_eq!(link.name, "My cluster");
        assert_eq!(link.addresses, "[2001:db8::1]:443,10.0.0.1:443");
        assert_eq!(link.link(), LINK);
        assert_eq!(parse(&LINK.replace("%5B", "[").replace("%5D", "]")), Some(link));
    }

    #[test]
    fn refuses_what_it_cannot_trust() {
        for bad in [
            LINK.replace("v=1", "v=2"),
            LINK.replace("AAECAw", "AAEC"),
            LINK.replace("10.0.0.1:443", "example.com:443"),
            LINK.replace("My%20cluster", "a%0Ab"),
            LINK.replace("&n=", "&n=x&n="),
            LINK.replace("prodigy-enroll:", "https:"),
        ] {
            assert_eq!(parse(&bad), None, "{bad}");
        }
    }
}
