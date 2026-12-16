//! Validation for Projects invitations read from verified private Space repos.

use atproto_space::{RecordUri, SpaceUri};
use atrium_api::types::string::{Cid, Tid};
use serde::Deserialize;

use crate::shared::SharedRecord;

pub const INVITATION_COLLECTION: &str = "social.crate.projects.invitation";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Invitation {
    #[serde(rename = "$type")]
    collection: String,
    board: String,
    recipient: String,
    role: String,
    created_at: String,
}

pub struct VerifiedInvitation {
    pub board: String,
    uri: String,
    cid: Cid,
    recipient: String,
}

/// Validate the locator and authenticated record before using its board ID.
/// The caller must obtain the row from the verified snapshot of `space` and
/// separately check current membership and board access.
pub fn verify_invitation(
    space: &SpaceUri,
    locator: &str,
    authenticated_did: &str,
    record: &SharedRecord,
) -> Option<VerifiedInvitation> {
    let invitation = owner_invitation(space, record)?;
    (locator.len() <= 512
        && RecordUri::parse(locator).ok()?.to_string() == invitation.uri
        && authenticated_did == invitation.recipient)
        .then_some(invitation)
}

/// Identify an owner-authored invitation from the verified snapshot of this Space.
/// This is a record lookup. The recipient's authorization and live membership
/// must still be checked separately.
pub fn owner_invitation(space: &SpaceUri, record: &SharedRecord) -> Option<VerifiedInvitation> {
    if record.repo != space.space_did
        || record.collection != INVITATION_COLLECTION
        || Tid::new(record.rkey.clone()).is_err()
    {
        return None;
    }
    let locator = RecordUri::new(
        space.clone(),
        record.repo.clone(),
        record.collection.clone(),
        record.rkey.clone(),
    );
    let cid = record.verified_cid.clone()?;
    let invite: Invitation = serde_json::from_value(record.value.clone()).ok()?;
    (invite.collection == INVITATION_COLLECTION
        && invite.role == "agent"
        && crate::shared::check_did(&invite.recipient).is_ok()
        && chrono::DateTime::parse_from_rfc3339(&invite.created_at).is_ok()
        && !invite.board.is_empty()
        && invite.board.len() <= 48
        && invite
            .board
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'))
    .then(|| VerifiedInvitation {
        board: invite.board,
        uri: locator.to_string(),
        cid,
        recipient: invite.recipient,
    })
}

pub const ACCEPTANCE_COLLECTION: &str = "social.crate.projects.invitationAcceptance";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Acceptance {
    #[serde(rename = "$type")]
    collection: String,
    invitation: InvitationReference,
    accepted_at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationReference {
    uri: String,
    cid: Cid,
}

impl VerifiedInvitation {
    pub fn locator(&self) -> &str {
        &self.uri
    }

    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    pub fn acceptance_record(&self, at: &str) -> serde_json::Value {
        serde_json::json!({
            "$type": ACCEPTANCE_COLLECTION,
            "invitation": {"uri": self.uri, "cid": self.cid},
            "acceptedAt": at
        })
    }

    /// Match a receipt from a verified snapshot of this invitation's Space.
    pub fn matches_acceptance(&self, record: &SharedRecord) -> bool {
        if record.repo != self.recipient
            || record.collection != ACCEPTANCE_COLLECTION
            || record.verified_cid.is_none()
            || Tid::new(record.rkey.clone()).is_err()
        {
            return false;
        }
        serde_json::from_value::<Acceptance>(record.value.clone()).is_ok_and(|receipt| {
            receipt.collection == ACCEPTANCE_COLLECTION
                && receipt.invitation.uri == self.uri
                && receipt.invitation.cid == self.cid
                && chrono::DateTime::parse_from_rfc3339(&receipt.accepted_at).is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_the_intended_did_can_use_an_owner_invitation_for_this_space() {
        let owner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
        let agent = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let outsider = "did:plc:cccccccccccccccccccccccc";
        let space = SpaceUri::parse(&format!(
            "at:space/{owner}/social.crate.projects.boardSpace/workspace-one"
        ))
        .unwrap();
        let key = "3222222222222";
        let locator = RecordUri {
            space: space.clone(),
            author_did: owner.into(),
            collection: INVITATION_COLLECTION.into(),
            rkey: key.into(),
        }
        .to_string();
        let mut record = SharedRecord {
            repo: owner.into(),
            committed_rev: None,
            collection: INVITATION_COLLECTION.into(),
            rkey: key.into(),
            verified_cid: Some(
                "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"
                    .parse()
                    .unwrap(),
            ),
            value: json!({
                "$type":INVITATION_COLLECTION,
                "board":"crate",
                "recipient":agent,
                "role":"agent",
                "createdAt":"2026-11-30T00:00:00Z"
            }),
        };

        let owner_record = owner_invitation(&space, &record).unwrap();
        assert_eq!(owner_record.recipient(), agent);
        assert_eq!(
            verify_invitation(&space, &locator, agent, &record)
                .unwrap()
                .board,
            "crate"
        );
        assert!(verify_invitation(&space, &locator, outsider, &record).is_none());
        assert!(
            verify_invitation(
                &space,
                &locator.replace("workspace-one", "workspace-two"),
                agent,
                &record
            )
            .is_none()
        );
        record.verified_cid = None;
        assert!(verify_invitation(&space, &locator, agent, &record).is_none());
        record.verified_cid = Some(
            "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"
                .parse()
                .unwrap(),
        );
        record.repo = outsider.into();
        assert!(verify_invitation(&space, &locator, agent, &record).is_none());
    }

    #[test]
    fn acceptance_is_bound_to_the_recipient_and_exact_invitation_version() {
        let recipient = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let locator = "at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/social.crate.projects.boardSpace/workspace-one/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/social.crate.projects.invitation/3222222222222";
        let cid: Cid = "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"
            .parse()
            .unwrap();
        let different_cid: Cid = "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyz"
            .parse()
            .unwrap();
        let mut record = SharedRecord {
            repo: recipient.into(),
            collection: ACCEPTANCE_COLLECTION.into(),
            rkey: "3222222222223".into(),
            verified_cid: Some(different_cid.clone()),
            committed_rev: None,
            value: json!({
                "$type": ACCEPTANCE_COLLECTION,
                "invitation": {"uri": locator, "cid": cid},
                "acceptedAt": "2026-11-30T00:00:00Z"
            }),
        };
        let invitation = VerifiedInvitation {
            board: "crate".into(),
            uri: locator.into(),
            cid: cid.clone(),
            recipient: recipient.into(),
        };
        assert!(invitation.matches_acceptance(&record));
        record.value["invitation"]["cid"] = json!(different_cid);
        assert!(!invitation.matches_acceptance(&record));
        record.value["invitation"]["cid"] = json!(cid);
        record.verified_cid = None;
        assert!(!invitation.matches_acceptance(&record));
        record.verified_cid = Some(different_cid);
        record.repo = "did:plc:cccccccccccccccccccccccc".into();
        assert!(!invitation.matches_acceptance(&record));
    }
}
