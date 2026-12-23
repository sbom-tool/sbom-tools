//! The address of a server, as a message may show it.

/// `address` without the parts that can hold a secret: the user name and the
/// password, the query and the fragment. Logs are kept, and often public.
///
/// When an `@` stands behind the host, only the scheme is left: the text
/// before it can be a password with a `/`, `?` or `#` in it, which only looks
/// like a host.
pub(crate) fn address_to_show(address: &str) -> String {
    let is_scheme = |text: &str| text.chars().all(|c| c.is_ascii_alphanumeric());
    let (scheme, rest) = match address.split_once("://") {
        Some((scheme, _)) if is_scheme(scheme) => address.split_at(scheme.len() + "://".len()),
        _ => ("", address),
    };
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if tail.contains('@') {
        return format!("{scheme}...");
    }
    let host = authority.rsplit('@').next().unwrap_or_default();
    let path = tail.split(['?', '#']).next().unwrap_or_default();
    format!("{scheme}{host}{path}")
}

#[cfg(test)]
mod tests {
    use super::address_to_show;

    #[test]
    fn an_address_is_shown_without_its_secrets() {
        for (address, shown) in [
            ("https://osv.example.com", "https://osv.example.com"),
            (
                "http://127.0.0.1:8080/feeds/kev.json",
                "http://127.0.0.1:8080/feeds/kev.json",
            ),
            (
                "https://us3r:s3cret@osv.example.com/api",
                "https://osv.example.com/api",
            ),
            ("https://t0ken@osv.example.com", "https://osv.example.com"),
            ("http://us3r:s3cret@[::1]:8080/k", "http://[::1]:8080/k"),
            // An `@` in the user name or the password itself.
            (
                "https://us3r@corp:s3@cret@osv.example.com/api",
                "https://osv.example.com/api",
            ),
            (
                "https://osv.example.com/k?token=t0ken",
                "https://osv.example.com/k",
            ),
            (
                "https://osv.example.com?token=t0ken",
                "https://osv.example.com",
            ),
            (
                "https://osv.example.com/k#t0ken",
                "https://osv.example.com/k",
            ),
            // A password that was not encoded: the host cannot be told.
            ("https://us3r:s3/cret@osv.example.com/api", "https://..."),
            ("https://us3r:12?cret@osv.example.com/api", "https://..."),
            ("https://us3r:12#cret@osv.example.com/api", "https://..."),
            (r"https://us3r:12\cret@osv.example.com/api", "https://..."),
            // Not an address of a server, but it may hold a secret as well.
            ("us3r:s3cret@osv.example.com/api", "osv.example.com/api"),
            (
                "osv.example.com/k?token=t0ken&next=http://x",
                "osv.example.com/k",
            ),
            ("ftp://us3r:s3cret@host/k", "ftp://host/k"),
            ("", ""),
        ] {
            assert_eq!(address_to_show(address), shown, "{address}");
        }
    }
}
