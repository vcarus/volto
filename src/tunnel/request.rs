//! How a request is routed, and the host and port rules both routes share.

#[cfg(any(test, doc))]
use crate::h3api::CONNECTION_SPECIFIC_FIELDS;
use crate::h3api::{Method, Request};

/// The `:protocol` token that asks for a UDP tunnel (RFC 9298 §3).
const CONNECT_UDP: &str = "connect-udp";

/// How a request should be handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route<'a> {
    /// CONNECT with no `:protocol`: a TCP tunnel (RFC 9114 §4.4).
    Tcp,
    /// CONNECT with `:protocol = connect-udp`: a UDP tunnel (RFC 9298).
    ConnectUdp,
    /// CONNECT with a `:protocol` this proxy does not implement.
    ///
    /// Borrowed from the request, so the name logged and refused is the token the client actually
    /// sent rather than one of a fixed few.
    UnsupportedProtocol(&'a str),
    /// Not a CONNECT request at all. This server is a proxy, not an origin.
    NotConnect,
}

/// Classifies a request by method and `:protocol`.
///
/// The pseudo-header is read straight off the [`Request`], as the tunnels read every other field of
/// one (D78).
pub(crate) fn route(req: &Request) -> Route<'_> {
    if req.method != Method::Connect {
        return Route::NotConnect;
    }

    match req.protocol.as_deref() {
        None => Route::Tcp,
        Some(CONNECT_UDP) => Route::ConnectUdp,
        Some(protocol) => Route::UnsupportedProtocol(protocol),
    }
}

/// The field, if any, that makes `req` malformed under RFC 9114 §4.2.
///
/// RFC 9114 §4.2's rule is that "any message containing connection-specific fields MUST be treated
/// as malformed". It is quoted in full in the HTTP/3 layer's request decoder (behind
/// [`crate::h3api::Resolver::resolve`]), where the `Connection` field itself is refused at decode
/// time. The fields RFC 9110 §7.6.1 names as connection-specific beyond `Connection` itself are
/// judged here rather than in the codec so that the answer can be a 400 instead of a reset:
/// RFC 9114 §4.1.2 lets a server "send an HTTP response indicating the error prior to closing or
/// resetting the stream", and a client is told more by a status than by `H3_MESSAGE_ERROR`.
///
/// Named one at a time so the log says which field was the problem.
///
/// Hidden, and public for the reason `gate::judgement` is (D83): the `request` fuzz target is
/// outside this crate and has to be able to hand every request `build_request` accepts to the
/// judgement a real one gets. It is not an entry point of its own; the request path calls this same
/// function.
#[doc(hidden)]
pub fn connection_specific_field(req: &Request) -> Option<&'static str> {
    let mut mask = 0u8;
    for (name, _) in req.fields.iter() {
        if let Some(index) = connection_specific_index(name) {
            mask |= 1u8 << index;
        }
    }
    first_connection_specific(mask)
}

/// The four names of [`CONNECTION_SPECIFIC_FIELDS`] this module judges, in the exact order they
/// appear there so multi-field precedence matches [`CONNECTION_SPECIFIC_FIELDS`].
pub(crate) const JUDGED_CONNECTION_SPECIFIC_FIELDS: [&str; 4] = [
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
];

/// Returns the index in [`JUDGED_CONNECTION_SPECIFIC_FIELDS`] for `name`, if it is one of the
/// connection-specific fields judged here.
pub(crate) fn connection_specific_index(name: &str) -> Option<usize> {
    JUDGED_CONNECTION_SPECIFIC_FIELDS
        .iter()
        .position(|field| name.eq_ignore_ascii_case(field))
}

/// Returns the highest-precedence field set in `mask`, matching
/// [`JUDGED_CONNECTION_SPECIFIC_FIELDS`].
pub(crate) fn first_connection_specific(mask: u8) -> Option<&'static str> {
    let index = usize::try_from(mask.trailing_zeros()).ok()?;
    JUDGED_CONNECTION_SPECIFIC_FIELDS.get(index).copied()
}

/// The two names of [`CONNECTION_SPECIFIC_FIELDS`] this module does not judge.
///
/// `connection` is refused by the HTTP/3 layer's request decoder, as the doc of
/// [`connection_specific_field`] says. The other is `te`, which RFC 9114 §4.2 exempts when it says
/// `trailers` and nothing else. That sentence is quoted in the same decoder, where the value is
/// checked and where the answer is the reset a malformed field section gets. So `te` is not judged
/// here, and its place in this list is the exemption rather than an oversight. The four names left
/// are judged here.
#[cfg(any(test, doc))]
const JUDGED_BY_THE_DECODER: [&str; 2] = ["connection", "te"];

/// Reads a port the way RFC 3986 §3.2.3 spells one, as the number it names.
///
/// That section: "The port subcomponent of authority is designated by an optional port number in
/// decimal following the host and delimited from it by a single colon (":") character", with the
/// grammar
///
/// ```text
/// port        = *DIGIT
/// ```
///
/// Stricter than `u16::from_str` and the grammar, so that a port has one spelling, as RFC 9110
/// §9.3.6 asks a server to "reject a CONNECT request that targets an empty or invalid port number".
/// Two spellings are refused:
///
/// * A sign, which `u16::from_str` takes and the grammar does not. Without the digit check
///   `example.com:+443` and `/.well-known/masque/udp/example.com/+443/` would be dialled as 443.
/// * A leading zero, which `*DIGIT` allows. `example.com:0443` and `example.com:000443` would be
///   dialled as 443. Refusing them is our rule, not the grammar's.
///
/// The empty string and zero are refused as well, which is not what `*DIGIT` says on its own. RFC
/// 9298 §3 requires `target_port` to "represent an integer between 1 and 65535 inclusive" and RFC
/// 9110 §9.3.6 names an empty port beside an invalid one. Zero alone is that refusal, not a leading
/// zero.
pub(crate) fn parse_port(text: &str) -> Result<u16, &'static str> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid port");
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err("port has a leading zero");
    }
    match text.parse() {
        Ok(0) => Err("port must not be zero"),
        Ok(port) => Ok(port),
        Err(_) => Err("invalid port"),
    }
}

/// The longest host a target may name, in bytes, without the brackets of an IPv6 literal.
///
/// Our rule. A DNS name is at most 255 octets, and an address literal is far shorter, so a longer
/// host can name nothing: `getaddrinfo` refuses it without a query. RFC 3986 §3.2.2 asks the same
/// of a URI's producer: "URI producers should use names that conform to the DNS syntax, even when
/// use of DNS is not immediately apparent, and should limit these names to no more than 255
/// characters in length." Refused as malformed, such a request costs no lookup, and the tunnel's
/// setup never keeps a host of the field section's size.
pub(crate) const MAX_HOST_LEN: usize = 255;

/// Judges a host the way both routes must, and gives back the host to dial.
///
/// `host` is what the route has cut out of its own syntax: the part of a CONNECT authority before
/// the port, brackets included, or the template's `target_host` once its percent-encoding is
/// decoded. Both routes call this and nothing else on the host, so one host gets one answer
/// whichever route names it. `tunnel::request::tests::both_routes_give_one_host_shape_one_answer`
/// holds the two to that, shape by shape.
///
/// The grammar is RFC 3986 §3.2.2's for an authority:
///
/// ```text
/// host        = IP-literal / IPv4address / reg-name
///
/// IP-literal = "[" ( IPv6address / IPvFuture  ) "]"
///
/// reg-name    = *( unreserved / pct-encoded / sub-delims )
/// ```
///
/// and RFC 9298 §3's for the template, which drops the brackets and keeps the other two:
/// "target_host = IPv6address / IPv4address / reg-name". What follows from the two:
///
/// * **Brackets hold an IPv6 address and nothing else.** RFC 3986 §3.2.2: "This is the only place
///   where square bracket characters are allowed in the URI syntax." A bracketed reg-name or IPv4
///   address is in neither grammar. IPvFuture is in the first, and the same section says what to do
///   with it: an application that does not know the version flag "should return an appropriate
///   error for "address mechanism not supported"". The template has no brackets at all. The
///   bracketed form is accepted there around an IPv6 address all the same, as in an authority; that
///   tolerance is ours.
/// * **A colon is an IPv6 address.** The authority route has already refused one outside brackets,
///   where it cannot be told from the port's. The template route writes an IPv6 literal bare: "if
///   "target_host" contains an IPv6 literal, the colons (":") MUST be percent-encoded" (RFC 9298
///   §3). A decoded host with a colon that is not an IPv6 address, such as `example.com:80`, is in
///   none of the three rules.
/// * **No zone index.** RFC 9298 §3: "Note that IPv6 scoped addressing zone identifiers are not
///   supported." RFC 3986 §3.2.2 says the same of its grammar: "This syntax does not support IPv6
///   scoped addressing zone identifiers." A scope names an interface on the client's side, which
///   means nothing on the proxy's. `Ipv6Addr` parses no zone, and the rule below refuses the "%" of
///   one written outside the address.
/// * **A reg-name is ASCII from two sets**, RFC 3986 §2.3's
///   `unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"` and §2.2's
///   `sub-delims = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="`. That rule also
///   covers an IPv4 address, whose digits and dots are in the first set. The grammar's third
///   member, `pct-encoded`, is refused: this is our rule. The authority route does not decode, and
///   the template route decodes once, as RFC 9298 §3.1 asks ("decodes their percent-encoding").
///   Neither RFC says what a "%" still in the host after that stands for, so both routes refuse it
///   rather than guess.
/// * **At most [`MAX_HOST_LEN`] bytes.** Our rule, and that constant says why.
///
/// A trailing dot is a reg-name character and stays: RFC 3986 §3.2.2 says the rightmost label of a
/// fully qualified name "may be followed by a single "."". What the name resolves to, and whether
/// that address may be reached, is the resolver's and the destination policy's question, not this
/// one.
///
/// The refusal is a reason for the debug line; each route answers it with the 400 it gives every
/// other malformed target.
pub(crate) fn parse_host(host: &str) -> Result<&str, &'static str> {
    let bytes = host.as_bytes();
    let (literal, bracketed) =
        if bytes.len() >= 2 && bytes[0] == b'[' && bytes[bytes.len() - 1] == b']' {
            (&host[1..bytes.len() - 1], true)
        } else {
            (host, false)
        };
    if literal.is_empty() {
        return Err("empty host");
    }
    if literal.len() > MAX_HOST_LEN {
        return Err("host is longer than any name or address");
    }

    if bracketed || literal.as_bytes().contains(&b':') {
        return match literal.parse::<std::net::Ipv6Addr>() {
            Ok(_) => Ok(literal),
            Err(_) if bracketed => Err("IP literal is not an IPv6 address"),
            Err(_) => Err("host with a colon is not an IPv6 address"),
        };
    }

    parse_reg_name_host(literal)
}

/// Judges an unbracketed registered name or IPv4 host without invoking `Ipv6Addr::from_str`.
pub(crate) fn parse_reg_name_host(literal: &str) -> Result<&str, &'static str> {
    if literal.is_empty() {
        return Err("empty host");
    }
    if literal.len() > MAX_HOST_LEN {
        return Err("host is longer than any name or address");
    }
    if literal.as_bytes().iter().any(|&b| b == b'[' || b == b']') {
        return Err("stray bracket in host");
    }
    let reg_name = |byte: u8| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            )
    };
    if !literal.bytes().all(reg_name) {
        return Err("host is not a registered name or an IP address");
    }
    Ok(literal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3api::FieldValue;
    use crate::tunnel::{tcp, udp};

    fn connect_with_protocol(protocol: Option<&str>) -> Request {
        let mut req = Request::new(Method::Connect);
        req.authority = Some("example.com".into());
        req.protocol = protocol.map(Into::into);
        req
    }

    #[test]
    fn the_protocol_pseudo_header_picks_the_tunnel() {
        assert_eq!(route(&connect_with_protocol(None)), Route::Tcp);
        assert_eq!(
            route(&connect_with_protocol(Some("connect-udp"))),
            Route::ConnectUdp
        );
        // The wire name survives, which is what makes a truthful 501 possible.
        assert_eq!(
            route(&connect_with_protocol(Some("connect-ip"))),
            Route::UnsupportedProtocol("connect-ip")
        );
        assert_eq!(
            route(&connect_with_protocol(Some("webtransport"))),
            Route::UnsupportedProtocol("webtransport")
        );
        // The method is judged first: this server proxies and does not serve.
        assert_eq!(
            route(&Request::new(Method::Other("GET".into()))),
            Route::NotConnect
        );
    }

    #[test]
    fn a_connection_specific_field_is_named_and_a_clean_request_is_not() {
        let mut clean = Request::new(Method::Connect);
        clean.authority = Some("example.com:443".into());
        clean
            .fields
            .append("te", FieldValue::from_static("trailers"));
        assert_eq!(connection_specific_field(&clean), None);

        for name in [
            "proxy-connection",
            "keep-alive",
            "transfer-encoding",
            "upgrade",
        ] {
            let mut request = Request::new(Method::Connect);
            request.authority = Some("example.com:443".into());
            request
                .fields
                .append(name, FieldValue::from_static("anything"));
            assert_eq!(connection_specific_field(&request), Some(name), "{name}");
        }
    }

    #[test]
    fn judged_connection_specific_fields_match_codec_list_in_order() {
        let expected: Vec<&str> = CONNECTION_SPECIFIC_FIELDS
            .iter()
            .copied()
            .filter(|name| !JUDGED_BY_THE_DECODER.contains(name))
            .collect();
        assert_eq!(expected.as_slice(), &JUDGED_CONNECTION_SPECIFIC_FIELDS);
    }

    #[test]
    fn connection_specific_field_keeps_list_precedence_over_wire_order() {
        let mut request = Request::new(Method::Connect);
        request.authority = Some("example.com:443".into());
        request
            .fields
            .append("upgrade", FieldValue::from_static("h2c"));
        request
            .fields
            .append("keep-alive", FieldValue::from_static("timeout=5"));
        assert_eq!(connection_specific_field(&request), Some("keep-alive"));

        request
            .fields
            .append("proxy-connection", FieldValue::from_static("keep-alive"));
        assert_eq!(
            connection_specific_field(&request),
            Some("proxy-connection")
        );
    }

    /// A host of [`MAX_HOST_LEN`] bytes is accepted on both routes and one byte more is refused on
    /// both, and the longest authority that can name a target is `tcp::MAX_AUTHORITY_LEN` long.
    #[test]
    fn a_host_is_at_most_max_host_len_bytes_on_both_routes() {
        let longest = "a".repeat(MAX_HOST_LEN);
        let over = "a".repeat(MAX_HOST_LEN + 1);
        let template = |host: &str| format!("{}{host}/53/", udp::WELL_KNOWN_PREFIX);

        assert_eq!(parse_host(&longest), Ok(longest.as_str()));
        assert!(parse_host(&over).is_err());
        assert!(tcp::split_authority(&format!("{longest}:65535")).is_ok());
        assert!(tcp::split_authority(&format!("{over}:1")).is_err());
        assert!(udp::parse_target(&template(&longest), None).is_ok());
        assert!(udp::parse_target(&template(&over), None).is_err());
        assert_eq!(
            format!("[{longest}]:65535").len(),
            tcp::MAX_AUTHORITY_LEN,
            "a host of the longest length in brackets, with the longest port"
        );
    }

    /// Every host shape, spelled once for each route, gets one answer from both parsers: the same
    /// host to dial, or a refusal from each.
    ///
    /// The routes spell a host differently, so each row gives both spellings: a CONNECT authority
    /// writes an IPv6 literal in brackets (RFC 3986 §3.2.2), and the template writes it bare with
    /// its colons escaped (RFC 9298 §3). The template's percent-encoding is its own syntax, so the
    /// template spelling of a shape is the CONNECT host encoded once.
    #[test]
    fn both_routes_give_one_host_shape_one_answer() {
        // (shape, CONNECT authority, template `target_host`, host dialled)
        let shapes: [(&str, &str, &str, Option<&str>); 22] = [
            (
                "reg-name",
                "example.com:443",
                "example.com",
                Some("example.com"),
            ),
            (
                "reg-name with a trailing dot",
                "example.com.:443",
                "example.com.",
                Some("example.com."),
            ),
            (
                "reg-name with every sub-delim",
                "a!$&'()*+,;=b:443",
                "a%21%24%26%27%28%29%2A%2B%2C%3B%3Db",
                Some("a!$&'()*+,;=b"),
            ),
            (
                "IPv4 literal",
                "192.0.2.1:443",
                "192.0.2.1",
                Some("192.0.2.1"),
            ),
            (
                "IPv6 literal",
                "[2001:db8::1]:443",
                "2001%3Adb8%3A%3A1",
                Some("2001:db8::1"),
            ),
            (
                "IPv6 literal ending in IPv4",
                "[::ffff:192.0.2.1]:443",
                "%3A%3Affff%3A192.0.2.1",
                Some("::ffff:192.0.2.1"),
            ),
            (
                "IPv6 literal, bracketed in the template too",
                "[2001:db8::1]:443",
                "%5B2001%3Adb8%3A%3A1%5D",
                Some("2001:db8::1"),
            ),
            (
                "bracketed reg-name",
                "[example.com]:443",
                "%5Bexample.com%5D",
                None,
            ),
            (
                "bracketed IPv4 literal",
                "[192.0.2.1]:443",
                "%5B192.0.2.1%5D",
                None,
            ),
            (
                "IPvFuture",
                "[v1.fe80::a+en1]:443",
                "%5Bv1.fe80%3A%3Aa%2Ben1%5D",
                None,
            ),
            (
                "zone index, raw",
                "[fe80::1%eth0]:443",
                "fe80%3A%3A1%25eth0",
                None,
            ),
            (
                "zone index, raw, bracketed",
                "[fe80::1%eth0]:443",
                "%5Bfe80%3A%3A1%25eth0%5D",
                None,
            ),
            (
                "zone index, percent-encoded (RFC 6874)",
                "[fe80::1%25eth0]:443",
                "fe80%3A%3A1%2525eth0",
                None,
            ),
            (
                "a colon that is not an IPv6 literal",
                "[example.com:80]:443",
                "example.com%3A80",
                None,
            ),
            ("empty", ":443", "", None),
            ("empty IP literal", "[]:443", "%5B%5D", None),
            (
                "a percent-encoded octet in the host",
                "ex%61mple.com:443",
                "ex%2561mple.com",
                None,
            ),
            (
                "non-ASCII",
                "b\u{fc}cher.example:443",
                "b%C3%BCcher.example",
                None,
            ),
            ("a space", "a b:443", "a%20b", None),
            ("a control character", "a\u{1}b:443", "a%01b", None),
            ("a slash", "a/b:443", "a%2Fb", None),
            (
                "a stray bracket",
                "example.com]:443",
                "example.com%5D",
                None,
            ),
        ];

        let mut disagreements = Vec::new();
        for (shape, authority, target_host, expected) in shapes {
            let connect = tcp::split_authority(authority)
                .ok()
                .map(|(host, port)| (host.to_owned(), port == 443));
            let template = udp::parse_target(
                &format!("{}{target_host}/443/", udp::WELL_KNOWN_PREFIX),
                None,
            )
            .ok()
            .map(|(host, port)| (host, port == 443));
            let expected = expected.map(|host| (host.to_owned(), true));
            if connect != expected || template != expected {
                disagreements.push(format!(
                    "{shape}: expected {expected:?}, CONNECT {authority:?} gave {connect:?}, \
                     template {target_host:?} gave {template:?}"
                ));
            }
        }
        assert!(
            disagreements.is_empty(),
            "{} shapes answered wrongly:\n{}",
            disagreements.len(),
            disagreements.join("\n")
        );
    }
}
