//! The message layer, `h3::message`.

use super::*;

// ---------------------------------------------------------------------------
// The message layer
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(config(1024))]

    /// The three parsers a peer's bytes reach never panic, and each accepts
    /// exactly the set its documentation names -- recomputed here rather than
    /// asked of the module under test.
    ///
    /// The acceptance sets are the point. `Method::parse` is RFC 9110 §5.6.2's
    /// `token`; `field_name` is that restricted by RFC 9114 §4.2's rule that an
    /// uppercase name is malformed; `FieldValue::parse` is VCHAR, `obs-text`, SP
    /// and HTAB, which refuses the three octets RFC 9114 §10.3 names, every
    /// other control character and DEL. A parser that drifted either way would
    /// change what this server calls malformed.
    #[test]
    fn the_message_parsers_accept_exactly_what_they_document(
        name in any_name_bytes(),
        value in any_value_bytes(),
        status in prop::collection::vec(any::<u8>(), 0..5),
    ) {
        const TCHAR: &[u8] = b"!#$%&'*+-.^_`|~";
        let is_tchar = |byte: &u8| byte.is_ascii_alphanumeric() || TCHAR.contains(byte);

        let token = !name.is_empty() && name.iter().all(is_tchar);
        prop_assert_eq!(Method::parse(&name).is_some(), token, "{:?}", name);
        if let Some(method) = Method::parse(&name) {
            prop_assert_eq!(method.as_str().as_bytes(), &name[..]);
            prop_assert_eq!(method == Method::Connect, name == b"CONNECT");
        }

        let lowercase_token = token && !name.iter().any(u8::is_ascii_uppercase);
        prop_assert_eq!(message::field_name(&name).is_some(), lowercase_token, "{:?}", name);

        let printable = value
            .iter()
            .all(|byte| matches!(byte, 0x21..=0x7e | 0x80..=0xff | b' ' | b'\t'));
        prop_assert_eq!(FieldValue::parse(&value).is_some(), printable, "{:?}", value);
        if let Some(parsed) = FieldValue::parse(&value) {
            prop_assert_eq!(parsed.as_bytes(), &value[..]);
            prop_assert_eq!(parsed.len(), value.len());
            prop_assert_eq!(parsed.is_empty(), value.is_empty());
        }

        let three_digits = status.len() == 3
            && status[0] != b'0'
            && status.iter().all(u8::is_ascii_digit);
        prop_assert_eq!(Status::parse(&status).is_some(), three_digits, "{:?}", status);
        if let Some(parsed) = Status::parse(&status) {
            prop_assert_eq!(parsed.as_str().as_bytes(), &status[..]);
        }
    }

    /// A field list built from arbitrary names answers lookups the same way
    /// whatever case the name is asked in, and never loses or reorders a value.
    ///
    /// `Fields` is a list because a field section is one, and `auth` walks
    /// `get_all` in arrival order to try each credential the client sent. The
    /// case folding is what keeps a lookup from depending on RFC 9114 §4.2's
    /// lowercase rule having been enforced somewhere else.
    ///
    /// The names that go *in* are lowercase, because that is all that can:
    /// `Fields::append` debug-asserts `field_name`, so a list is only ever built
    /// out of names the parser already accepted. It is the lookups that vary in
    /// case, which is the direction the folding exists for.
    #[test]
    fn a_field_list_keeps_every_value_in_order_and_folds_case_on_lookup(
        entries in prop::collection::vec(
            ("[a-z0-9-]{1,8}", prop::collection::vec(0x21u8..=0x7e, 0..8)),
            0..8,
        ),
    ) {
        let mut fields = Fields::new();
        for (name, value) in &entries {
            fields.append(
                name.as_str(),
                FieldValue::parse(value).expect("a printable value"),
            );
        }

        prop_assert_eq!(fields.len(), entries.len());
        prop_assert_eq!(fields.is_empty(), entries.is_empty());
        prop_assert_eq!(fields.iter().count(), entries.len());

        for (name, _) in &entries {
            let expected: Vec<&[u8]> = entries
                .iter()
                .filter(|(other, _)| other.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_slice())
                .collect();

            for spelling in [name.to_lowercase(), name.to_uppercase(), name.clone()] {
                let found: Vec<&[u8]> = fields
                    .get_all(&spelling)
                    .map(FieldValue::as_bytes)
                    .collect();
                prop_assert_eq!(&found, &expected, "as {:?}", spelling);
                prop_assert!(fields.contains(&spelling));
                prop_assert_eq!(
                    fields.get(&spelling).map(FieldValue::as_bytes),
                    expected.first().copied()
                );
            }
        }
    }

    /// Arbitrary pseudo-headers on a [`Request`] never panic anything that reads
    /// one.
    ///
    /// The complement of the `build_request` properties below, and the half they
    /// cannot state: this is a [`Request`] nobody validated. Every field of the
    /// type is `pub` and `Option<Box<str>>`, so a combination the validator
    /// would never have produced -- a classic CONNECT carrying a path, a
    /// `:protocol` on a GET -- can be built directly here. What it pins is the
    /// message type itself: its `Debug`, its field lookups and its `clone`
    /// assume nothing about which pseudo-headers are set. The readers past the
    /// message layer (authentication, the router, the tunnels) are not called
    /// here.
    #[test]
    fn arbitrary_pseudo_headers_never_panic_the_message_layer(
        method in any_name_bytes(),
        scheme in prop::option::of("\\PC{0,16}"),
        authority in prop::option::of("\\PC{0,16}"),
        path in prop::option::of("\\PC{0,32}"),
        query in prop::option::of("\\PC{0,16}"),
        protocol in prop::option::of("\\PC{0,16}"),
        fields in prop::collection::vec(("[a-z-]{1,8}", "[\\x21-\\x7e]{0,8}"), 0..4),
    ) {
        let method = Method::parse(&method).unwrap_or(Method::Connect);
        let mut request = Request::new(method.clone());
        request.scheme = scheme.map(Into::into);
        request.authority = authority.map(Into::into);
        request.path = path.map(Into::into);
        request.query = query.map(Into::into);
        request.protocol = protocol.map(Into::into);
        for (name, value) in &fields {
            request.fields.append(
                name.as_str(),
                FieldValue::parse(value.as_bytes()).expect("a printable value"),
            );
        }

        // Everything a request is read through, on a request nobody validated.
        prop_assert_eq!(&request.method, &method);
        prop_assert_eq!(request.fields.len(), fields.len());
        let _ = format!("{request:?}");
        let _ = request.fields.get("host");
        let _ = request.fields.get_all("proxy-authorization").count();
        let _ = request.clone();
    }
}
