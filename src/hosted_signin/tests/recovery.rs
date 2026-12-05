//! Disposable local rehearsal. No scheduler, credentials, or private tools
//! are added to the public discovery preview.

use std::{collections::BTreeSet, fs, io::Write};

use atrium_oauth::CallbackParams;
use atrium_xrpc::XrpcClient;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use crate_projects::{
    TemplatePackage,
    personal::{PersonalSpace, RecordWrite, WriteAction},
    planner::GOAL,
};

use crate::mcp_account::tests::{fixture_backup_account, invoke};

use super::*;

const BACKUP_APP: &str = "https://backup-fixture.example";
const RESTORE_APP: &str = "https://restore-fixture.example";
const KEY: &str = "3jzfcijpj2z2a";

async fn consent(
    pds: &SyntheticPds,
    app: &str,
    scope: Option<&str>,
) -> impl XrpcClient + Sync + use<> {
    let key = fixture_key();
    let mut login = pds::PdsLogin::new(app, DID, PDS, key.path().to_str().unwrap())
        .unwrap()
        .with_transport(pds.clone());
    if let Some(scope) = scope {
        login = login.with_private_scope(scope.to_owned());
    }
    let transaction = login.begin_session().await.unwrap();
    assert_eq!(transaction.issuer, PDS);
    assert!(
        transaction
            .authorize
            .starts_with(&format!("{PDS}/authorize?"))
    );
    let (did, session) = (transaction.finish)(CallbackParams {
        code: "synthetic-pds-code".into(),
        state: Some(transaction.state),
        iss: Some(transaction.issuer),
    })
    .await
    .unwrap();
    assert_eq!(did, DID);
    session
}

#[tokio::test]
async fn scheduled_backup_and_restore_use_distinct_app_consents() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let package =
            TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner"))
                .unwrap();
        let space = PersonalSpace::new(&package, DID).unwrap();
        let read_scope = space.scope(false, None).unwrap();
        let restore_scope = space
            .scope(false, Some((GOAL, WriteAction::Create)))
            .unwrap();
        assert_ne!(read_scope, restore_scope);
        let pds = SyntheticPds::default();
        let repo = {
            let mut state = pds.0.lock().unwrap();
            state.approved_apps = [
                (
                    format!("{BACKUP_APP}{AT_CLIENT}"),
                    format!("atproto {read_scope}"),
                ),
                (
                    format!("{RESTORE_APP}{AT_CLIENT}"),
                    format!("atproto {restore_scope}"),
                ),
            ]
            .into();
            state.repo.clone()
        };
        let goal = json!(package.manifest().collections[GOAL].examples[0]);
        repo.seed_synthetic_backup(GOAL, KEY, goal.clone());

        let identity_only = consent(&pds, ISSUER, None).await;
        assert!(
            space
                .list(&identity_only, GOAL, None, None)
                .await
                .unwrap_err()
                .contains("ScopeMissingError")
        );

        let reader = consent(&pds, BACKUP_APP, Some(&read_scope)).await;
        let denied = space
            .write(
                &reader,
                RecordWrite {
                    action: WriteAction::Create,
                    collection: GOAL,
                    key: Some(KEY),
                    value: &goal,
                },
            )
            .await
            .unwrap_err();
        assert!(denied.contains("ScopeMissingError"));
        let reader = fixture_backup_account(reader, BTreeSet::new()).unwrap();
        let read = json!({"id":"planner"});
        let output = tempfile::tempdir().unwrap();
        let artifact = output.path().join("scheduled-planner-backup.enc");
        let run_id = nonce();
        let aad = format!("{run_id}:{}", space.uri());
        let key =
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &rand::random::<[u8; 32]>()).unwrap());
        let iv = rand::random::<[u8; 12]>();
        let scheduled = tokio::time::Instant::now() + Duration::from_millis(5);
        assert!(!artifact.exists());
        tokio::time::sleep_until(scheduled).await;
        let backup = invoke(&reader, "export_space", read.clone()).await.unwrap();
        assert!(tokio::time::Instant::now() >= scheduled);
        assert_eq!(backup["space"], space.uri());
        assert_eq!(
            backup["collections"][GOAL],
            json!([{"rkey":KEY,"value":goal}])
        );
        let mut sealed = serde_json::to_vec(&backup).unwrap();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(iv),
            Aad::from(aad.as_bytes()),
            &mut sealed,
        )
        .unwrap();
        let mut envelope = iv.to_vec();
        envelope.extend_from_slice(&sealed);
        let digest: [u8; 32] = Sha256::digest(&envelope).into();
        let mut temp = tempfile::NamedTempFile::new_in(output.path()).unwrap();
        temp.write_all(&envelope).unwrap();
        temp.as_file().sync_all().unwrap();
        temp.persist_noclobber(&artifact).unwrap();

        // Reset just the disposable fixture's data to rehearse a same-Space restore.
        // Neither app receives delete permission.
        repo.clear_synthetic_backup();
        let restore = consent(&pds, RESTORE_APP, Some(&restore_scope)).await;
        let denied = space
            .write(
                &restore,
                RecordWrite {
                    action: WriteAction::Update,
                    collection: GOAL,
                    key: Some(KEY),
                    value: &goal,
                },
            )
            .await
            .unwrap_err();
        assert!(denied.contains("ScopeMissingError"));
        let restore = fixture_backup_account(restore, BTreeSet::from([GOAL.to_owned()])).unwrap();
        let mut bytes = fs::read(&artifact).unwrap();
        let recovered_digest: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(recovered_digest, digest);
        let (stored_iv, ciphertext) = bytes.split_at_mut(12);
        let nonce = Nonce::try_assume_unique_for_key(stored_iv).unwrap();
        let plaintext = key
            .open_in_place(nonce, Aad::from(aad.as_bytes()), ciphertext)
            .unwrap();
        let recovered: Value = serde_json::from_slice(plaintext).unwrap();
        assert_eq!(recovered, backup);
        let args = json!({"id":"planner","backup":recovered});
        let rejected = invoke(&reader, "import_space", args.clone())
            .await
            .unwrap_err();
        assert!(rejected.contains("only has consent to read"));

        // A scheduler consent revocation affects only that app's PDS token.
        pds.0
            .lock()
            .unwrap()
            .grants
            .retain(|_, (client, _, _)| client != &format!("{BACKUP_APP}{AT_CLIENT}"));
        assert!(
            invoke(&reader, "export_space", read.clone())
                .await
                .unwrap_err()
                .contains("ScopeMissingError")
        );
        assert_eq!(
            invoke(&restore, "import_space", args.clone())
                .await
                .unwrap(),
            json!({"created":1,"unchanged":0})
        );
        let reopened = consent(&pds, BACKUP_APP, Some(&read_scope)).await;
        let reopened = fixture_backup_account(reopened, BTreeSet::new()).unwrap();
        assert_eq!(
            invoke(&reopened, "export_space", read).await.unwrap(),
            backup
        );
        assert_eq!(
            invoke(&restore, "import_space", args).await.unwrap(),
            json!({"created":0,"unchanged":1})
        );
    })
    .await
    .expect("synthetic recovery completed within the test budget");
}
