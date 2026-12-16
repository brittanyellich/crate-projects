// vlpds resolves the implicit Space authority to the verified token subject
// and emits query parameters in schema order when issuing permissions.
pub(crate) fn same_scopes<'a>(
    expected: impl Iterator<Item = &'a str>,
    granted: &str,
    did: &str,
) -> bool {
    use std::collections::BTreeSet;

    fn canonical(scope: &str, did: &str) -> Option<(String, Vec<(String, String)>)> {
        if matches!(scope, "atproto" | "offline_access") {
            return Some((scope.into(), Vec::new()));
        }
        let (kind, query) = scope.split_once('?')?;
        if !kind.starts_with("space:") {
            return None;
        }
        let mut params = Vec::new();
        let mut authority = None;
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if key == "authority" {
                if authority.is_some() {
                    return None;
                }
                authority = Some(if value == "self" {
                    did.to_owned()
                } else if value == "*" {
                    "*".to_owned()
                } else {
                    atrium_api::types::string::Did::new(value.into_owned())
                        .ok()?
                        .as_str()
                        .to_owned()
                });
            } else {
                params.push((key.into_owned(), value.into_owned()));
            }
        }
        params.push(("authority".into(), authority.unwrap_or_else(|| did.into())));
        if !params.iter().any(|(key, _)| key == "skey") {
            params.push(("skey".into(), "*".into()));
        }
        params.sort_unstable();
        Some((kind.into(), params))
    }

    let normalize = |values: Vec<&str>| {
        values
            .into_iter()
            .map(|scope| canonical(scope, did))
            .collect::<Option<BTreeSet<_>>>()
    };
    match (
        normalize(expected.flat_map(str::split_ascii_whitespace).collect()),
        normalize(granted.split_ascii_whitespace().collect()),
    ) {
        (Some(expected), Some(granted)) => expected == granted,
        _ => false,
    }
}

#[cfg(test)]
#[test]
fn offline_access_must_match_the_requested_profile() {
    let did = "did:plc:abcdefghijklmnopqrstuvwx";
    assert!(same_scopes(
        ["atproto", "offline_access"].into_iter(),
        "offline_access atproto",
        did
    ));
    assert!(!same_scopes(
        ["atproto", "offline_access"].into_iter(),
        "atproto",
        did
    ));
    assert!(!same_scopes(
        ["atproto"].into_iter(),
        "atproto offline_access",
        did
    ));
}

#[cfg(test)]
#[test]
fn explicit_space_authorities_must_match_even_when_the_actor_is_a_member() {
    let member = "did:plc:zyxwvutsrqponmlkjihgfedc";
    let expected = "space:social.crate.projects.boardSpace?authority=did:plc:abcdefghijklmnopqrstuvwx&skey=projects&action=read";
    assert!(same_scopes([expected].into_iter(), expected, member));
    assert!(!same_scopes(
        [expected].into_iter(),
        "space:social.crate.projects.boardSpace?authority=self&skey=projects&action=read",
        member,
    ));
    assert!(!same_scopes(
        [expected].into_iter(),
        "space:social.crate.projects.boardSpace?skey=projects&action=read",
        member,
    ));
}

#[cfg(test)]
#[test]
fn wildcard_authority_matches_only_itself() {
    let did = "did:plc:abcdefghijklmnopqrstuvwx";
    let expected = "space:a.b.c?authority=*&action=read space:a.b.c?skey=k&action=read";
    let granted = format!(
        "space:a.b.c?skey=k&action=read&authority={did} space:a.b.c?authority=*&action=read"
    );
    assert!(same_scopes([expected].into_iter(), &granted, did));
    assert!(!same_scopes(
        [expected].into_iter(),
        &granted.replace("authority=*", &format!("authority={did}")),
        did
    ));
}
