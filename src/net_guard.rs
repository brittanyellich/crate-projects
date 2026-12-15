//! Outbound HTTP guards for hosts named by DID documents (member PDSes and
//! `did:web` identities): HTTPS only, public addresses only, no redirects.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

/// Whether an address may be contacted for a host taken from a DID document.
pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_unspecified()
                || ip.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0)
                || (a == 198 && (18..20).contains(&b))
                || a >= 240)
        }
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(v4));
            }
            let first = ip.segments()[0];
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || first == 0x2001 && ip.segments()[1] == 0x0db8
                || first == 0x0064)
        }
    }
}

/// A bare public HTTPS origin, rejecting IP literals outside public ranges and
/// single-label hosts before any DNS lookup.
pub fn public_origin(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "invalid origin")?;
    let bare = url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    let host_ok = match url.host() {
        Some(Host::Domain(domain)) => {
            domain.contains('.')
                && !domain.ends_with(".localhost")
                && !domain.ends_with(".local")
                && !domain.ends_with(".internal")
        }
        Some(Host::Ipv4(ip)) => public_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => public_ip(IpAddr::V6(ip)),
        None => false,
    };
    if !bare || !host_ok {
        return Err("expected a bare public HTTPS origin".into());
    }
    Ok(url)
}

/// Resolves names and drops the request if any answer is non-public, so a
/// rebinding answer cannot reach internal addresses.
#[derive(Default)]
pub struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 443))
                .await?
                .collect();
            if addrs.is_empty() || addrs.iter().any(|addr| !public_ip(addr.ip())) {
                return Err("host resolves to a non-public address".into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// The same guard for the Spaces client's reqwest version.
#[derive(Default)]
pub struct PublicSpaceResolver;

impl atproto_space_client::reqwest::dns::Resolve for PublicSpaceResolver {
    fn resolve(
        &self,
        name: atproto_space_client::reqwest::dns::Name,
    ) -> atproto_space_client::reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
                .await?
                .collect();
            if addrs.is_empty() || addrs.iter().any(|addr| !public_ip(addr.ip())) {
                return Err("host resolves to a non-public address".into());
            }
            Ok(Box::new(addrs.into_iter()) as atproto_space_client::reqwest::dns::Addrs)
        })
    }
}

/// A Spaces client for member PDSes named by DID documents.
pub fn public_space_client(
    timeout: Duration,
) -> Result<atproto_space_client::reqwest::Client, String> {
    atproto_space_client::reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(atproto_space_client::reqwest::redirect::Policy::none())
        .timeout(timeout)
        .dns_resolver(Arc::new(PublicSpaceResolver))
        .build()
        .map_err(|_| "could not initialize the public HTTPS client".into())
}

/// A client for hosts named by DID documents.
pub fn public_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .dns_resolver(Arc::new(PublicResolver))
        .build()
        .map_err(|_| "could not initialize the public HTTPS client".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_internal_addresses_and_non_bare_origins() {
        for bad in [
            "http://pds.example.com/",
            "https://localhost/",
            "https://127.0.0.1/",
            "https://10.1.2.3/",
            "https://169.254.169.254/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://pds.internal/",
            "https://user@pds.example.com/",
            "https://pds.example.com/path",
        ] {
            assert!(public_origin(bad).is_err(), "{bad}");
        }
        assert!(public_origin("https://pds.example.com/").is_ok());
        assert!(public_origin("https://8.8.8.8/").is_ok());
    }

    #[tokio::test]
    async fn resolver_refuses_loopback_names() {
        let name: Name = "localhost".parse().unwrap();
        assert!(PublicResolver.resolve(name).await.is_err());
    }
}
