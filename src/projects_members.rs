//! The effective member list of a Projects Space, computed from verified
//! `social.crate.projects.member` records plus an optional migration fallback.

use std::collections::BTreeMap;

use atproto_space::SpaceUri;
use atrium_api::types::string::Cid;
use serde::Deserialize;

use crate::projects_invitation::ACCEPTANCE_COLLECTION;
use crate::shared::SharedRecord;

pub const MEMBER_COLLECTION: &str = "social.crate.projects.member";
/// Members besides the owner.
pub const MAX_MEMBERS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberRole {
    Admin,
    Human,
    Agent,
    /// Owner-only: the DID is not a member, overriding admin records and the fallback.
    Removed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedMember {
    pub role: MemberRole,
    pub label: Option<String>,
    /// The repo that wrote the deciding record, or `None` for the fallback.
    pub granted_by: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MemberRecord {
    #[serde(rename = "$type")]
    collection: String,
    member: String,
    role: MemberRole,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    invitation: Option<Reference>,
    created_at: String,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Reference {
    uri: String,
    cid: Cid,
}

/// Accept `did:plc` and host-only `did:web` identities.
pub fn member_did(did: &str) -> bool {
    if let Some(id) = did.strip_prefix("did:plc:") {
        return id.len() == 24
            && id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte));
    }
    did.strip_prefix("did:web:").is_some_and(|host| {
        (4..=253).contains(&host.len())
            && host.contains('.')
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
    })
}

fn parse(space: &SpaceUri, record: &SharedRecord) -> Option<MemberRecord> {
    record.verified_cid.as_ref()?;
    if record.collection != MEMBER_COLLECTION {
        return None;
    }
    let value: MemberRecord = serde_json::from_value(record.value.clone()).ok()?;
    (value.collection == MEMBER_COLLECTION
        && value.member == record.rkey
        && value.member != space.space_did.as_str()
        && member_did(&value.member)
        && chrono::DateTime::parse_from_rfc3339(&value.created_at).is_ok()
        && value
            .label
            .as_ref()
            .is_none_or(|label| !label.trim().is_empty() && label.len() <= 120))
    .then_some(value)
}

fn accepted(records: &[SharedRecord], member: &str, invitation: &Reference) -> bool {
    records.iter().any(|record| {
        record.repo == member
            && record.collection == ACCEPTANCE_COLLECTION
            && record.verified_cid.is_some()
            && serde_json::from_value::<Reference>(record.value["invitation"].clone())
                .is_ok_and(|reference| reference == *invitation)
    })
}

/// Compute the members of `space` (the owner is implicit and not included).
///
/// Owner-written records decide first. Effective admins may then add humans
/// and agents, but not admins, for DIDs the owner has not decided. Records that
/// name an invitation count only once the member has accepted it. `fallback`
/// fills DIDs with no record and is meant only for migrating a legacy roster.
pub fn effective_members(
    space: &SpaceUri,
    records: &[SharedRecord],
    fallback: &BTreeMap<String, (MemberRole, String)>,
) -> BTreeMap<String, ResolvedMember> {
    let owner = space.space_did.as_str();
    let usable = |record: &&SharedRecord| {
        parse(space, record).filter(|value| {
            value
                .invitation
                .as_ref()
                .is_none_or(|invitation| accepted(records, &value.member, invitation))
        })
    };
    let mut members = BTreeMap::new();
    let mut removed = std::collections::BTreeSet::new();
    for record in records.iter().filter(|record| record.repo == owner) {
        if let Some(value) = usable(&record) {
            if value.role == MemberRole::Removed {
                removed.insert(value.member);
                continue;
            }
            members.insert(
                value.member,
                ResolvedMember {
                    role: value.role,
                    label: value.label,
                    granted_by: Some(owner.to_owned()),
                },
            );
        }
    }
    let admins: Vec<String> = members
        .iter()
        .filter(|(_, member)| member.role == MemberRole::Admin)
        .map(|(did, _)| did.clone())
        .collect();
    let mut by_admin: Vec<&SharedRecord> = records
        .iter()
        .filter(|record| admins.contains(&record.repo))
        .collect();
    by_admin.sort_by(|a, b| (&a.repo, &a.rkey).cmp(&(&b.repo, &b.rkey)));
    for record in by_admin {
        let Some(value) = usable(&record) else {
            continue;
        };
        if matches!(value.role, MemberRole::Human | MemberRole::Agent)
            && !members.contains_key(&value.member)
            && !removed.contains(&value.member)
        {
            members.insert(
                value.member,
                ResolvedMember {
                    role: value.role,
                    label: value.label,
                    granted_by: Some(record.repo.clone()),
                },
            );
        }
    }
    for (did, (role, label)) in fallback {
        if did != owner && member_did(did) && !members.contains_key(did) && !removed.contains(did) {
            members.insert(
                did.clone(),
                ResolvedMember {
                    role: *role,
                    label: Some(label.clone()),
                    granted_by: None,
                },
            );
        }
    }
    members.into_iter().take(MAX_MEMBERS).collect()
}

/// DIDs the owner has removed with a verified `removed` record. A removal
/// overrides every other source of membership, the legacy roster included.
pub fn owner_removed(
    space: &SpaceUri,
    records: &[SharedRecord],
) -> std::collections::BTreeSet<String> {
    records
        .iter()
        .filter(|record| record.repo == space.space_did.as_str())
        .filter_map(|record| parse(space, record))
        .filter(|value| value.role == MemberRole::Removed)
        .map(|value| value.member)
        .collect()
}

/// Whether `actor` may write a member record with `role` in `space`.
pub fn may_assign(
    space: &SpaceUri,
    members: &BTreeMap<String, ResolvedMember>,
    actor: &str,
    role: MemberRole,
) -> bool {
    actor == space.space_did.as_str()
        || (matches!(role, MemberRole::Human | MemberRole::Agent)
            && members
                .get(actor)
                .is_some_and(|member| member.role == MemberRole::Admin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const OWNER: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    const ADMIN: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
    const HUMAN: &str = "did:web:pieter.example.com";
    const AGENT: &str = "did:plc:cccccccccccccccccccccccc";
    const CID: &str = "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy";

    fn space() -> SpaceUri {
        SpaceUri::parse(&format!(
            "at:space/{OWNER}/social.crate.projects.boardSpace/projects"
        ))
        .unwrap()
    }

    fn member(repo: &str, did: &str, role: &str) -> SharedRecord {
        SharedRecord {
            repo: repo.into(),
            collection: MEMBER_COLLECTION.into(),
            rkey: did.into(),
            verified_cid: Some(CID.parse().unwrap()),
            value: json!({"$type":MEMBER_COLLECTION,"member":did,"role":role,
                "createdAt":"2026-12-15T00:00:00Z"}),
        }
    }

    #[test]
    fn owner_and_admin_records_decide_roles() {
        let records = vec![
            member(OWNER, ADMIN, "admin"),
            member(ADMIN, HUMAN, "human"),
            member(ADMIN, AGENT, "admin"),
            member(AGENT, "did:plc:dddddddddddddddddddddddd", "human"),
        ];
        let members = effective_members(&space(), &records, &BTreeMap::new());
        assert_eq!(members.len(), 2);
        assert_eq!(members[ADMIN].role, MemberRole::Admin);
        assert_eq!(members[HUMAN].role, MemberRole::Human);
        assert_eq!(members[HUMAN].granted_by.as_deref(), Some(ADMIN));
        assert!(may_assign(&space(), &members, ADMIN, MemberRole::Agent));
        assert!(!may_assign(&space(), &members, ADMIN, MemberRole::Admin));
        assert!(!may_assign(&space(), &members, HUMAN, MemberRole::Agent));
        assert!(may_assign(&space(), &members, OWNER, MemberRole::Admin));
    }

    #[test]
    fn owner_record_wins_and_unverified_or_mismatched_records_are_ignored() {
        let mut unverified = member(OWNER, AGENT, "agent");
        unverified.verified_cid = None;
        let mut mismatched = member(OWNER, HUMAN, "human");
        mismatched.rkey = AGENT.into();
        let records = vec![
            member(OWNER, ADMIN, "admin"),
            member(ADMIN, HUMAN, "agent"),
            member(OWNER, HUMAN, "human"),
            unverified,
            mismatched,
            member(OWNER, OWNER, "agent"),
        ];
        let members = effective_members(&space(), &records, &BTreeMap::new());
        assert_eq!(members[HUMAN].role, MemberRole::Human);
        assert!(!members.contains_key(AGENT));
        assert!(!members.contains_key(OWNER));
    }

    #[test]
    fn invited_members_count_once_accepted() {
        let uri = format!("at:space/{OWNER}/x/{AGENT}");
        let mut invited = member(OWNER, AGENT, "agent");
        invited.value["invitation"] = json!({"uri":uri,"cid":CID});
        let pending = effective_members(&space(), &[invited.clone()], &BTreeMap::new());
        assert!(pending.is_empty());
        let acceptance = SharedRecord {
            repo: AGENT.into(),
            collection: ACCEPTANCE_COLLECTION.into(),
            rkey: "3l2abc".into(),
            verified_cid: Some(CID.parse().unwrap()),
            value: json!({"invitation":{"uri":uri,"cid":CID},"acceptedAt":"2026-12-15T00:00:00Z"}),
        };
        let members = effective_members(&space(), &[invited, acceptance], &BTreeMap::new());
        assert_eq!(members[AGENT].role, MemberRole::Agent);
    }

    #[test]
    fn fallback_fills_only_missing_members() {
        let fallback = BTreeMap::from([
            (AGENT.to_owned(), (MemberRole::Agent, "Agent".to_owned())),
            (HUMAN.to_owned(), (MemberRole::Agent, "Pieter".to_owned())),
            (OWNER.to_owned(), (MemberRole::Agent, "Owner".to_owned())),
        ]);
        let records = vec![member(OWNER, HUMAN, "human")];
        let members = effective_members(&space(), &records, &fallback);
        assert_eq!(members[HUMAN].role, MemberRole::Human);
        assert_eq!(members[AGENT].granted_by, None);
        assert!(!members.contains_key(OWNER));
    }

    #[test]
    fn owner_removal_overrides_admin_records_and_fallback() {
        let fallback =
            BTreeMap::from([(AGENT.to_owned(), (MemberRole::Agent, "Agent".to_owned()))]);
        let records = vec![
            member(OWNER, ADMIN, "admin"),
            member(ADMIN, HUMAN, "human"),
            member(OWNER, HUMAN, "removed"),
            member(OWNER, AGENT, "removed"),
        ];
        let members = effective_members(&space(), &records, &fallback);
        assert_eq!(members.keys().collect::<Vec<_>>(), [ADMIN]);
        assert!(!may_assign(&space(), &members, ADMIN, MemberRole::Removed));
    }

    /// Replayed member records written straight to an admin's repo can't
    /// touch the owner, other admins, owner decisions, or reach above admin.
    #[test]
    fn admin_records_never_reach_the_owner_or_above_admin() {
        const OTHER_ADMIN: &str = "did:plc:eeeeeeeeeeeeeeeeeeeeeeee";
        let records = vec![
            member(OWNER, ADMIN, "admin"),
            member(OWNER, OTHER_ADMIN, "admin"),
            member(OWNER, HUMAN, "human"),
            // Self-promotion attempts, demoting or removing the owner, an
            // "owner" role value, and overriding the owner and another admin.
            member(ADMIN, ADMIN, "human"),
            member(ADMIN, OWNER, "removed"),
            member(ADMIN, OWNER, "human"),
            member(ADMIN, AGENT, "owner"),
            member(ADMIN, HUMAN, "removed"),
            member(ADMIN, OTHER_ADMIN, "removed"),
            member(ADMIN, "did:plc:dddddddddddddddddddddddd", "admin"),
        ];
        let members = effective_members(&space(), &records, &BTreeMap::new());
        assert_eq!(members[ADMIN].role, MemberRole::Admin);
        assert_eq!(members[OTHER_ADMIN].role, MemberRole::Admin);
        assert_eq!(members[HUMAN].role, MemberRole::Human);
        assert_eq!(members.len(), 3, "{members:?}");
        assert!(serde_json::from_value::<MemberRole>(json!("owner")).is_err());
        for role in [MemberRole::Admin, MemberRole::Removed] {
            assert!(!may_assign(&space(), &members, ADMIN, role));
            assert!(may_assign(&space(), &members, OWNER, role));
        }
    }

    #[test]
    fn member_dids_are_plc_or_host_only_web() {
        assert!(member_did(AGENT));
        assert!(member_did(HUMAN));
        for bad in [
            "did:web:localhost",
            "did:web:example.com:user",
            "did:web:example.com%3A8080",
            "did:web:-bad.example",
            "did:plc:short",
            "did:key:z6Mk",
        ] {
            assert!(!member_did(bad), "{bad}");
        }
    }

    #[test]
    fn members_are_capped() {
        let records: Vec<_> = (0..70)
            .map(|index| member(OWNER, &format!("did:web:m{index}.example.com"), "agent"))
            .collect();
        assert_eq!(
            effective_members(&space(), &records, &BTreeMap::new()).len(),
            MAX_MEMBERS
        );
    }
}
