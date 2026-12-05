use std::{path::Path, process::Command};

fn validate(fixture: &str) -> std::process::Output {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    Command::new(env!("CARGO_BIN_EXE_crate-projects"))
        .arg("validate")
        .arg(path)
        .output()
        .expect("run validation CLI")
}

#[test]
fn accepts_a_matching_record_type() {
    let output = validate("valid-template.json");
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("Valid template manifest"));
}

#[test]
fn rejects_a_mismatched_record_type_with_its_field_path() {
    let output = validate("invalid-template.json");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("collections.social.crate.planner.goal.examples[0].$type"));
}

#[test]
fn validates_a_template_directory() {
    let output = validate("independent");
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("Valid template package"));
}

#[test]
fn weekly_preview_scope_grants_only_reflection_create_on_the_named_pilot() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |package: &Path, key: &str| {
        Command::new(env!("CARGO_BIN_EXE_crate-projects"))
            .arg("planner-weekly-preview-scope")
            .arg(package)
            .arg("did:plc:abcdefghijklmnopqrstuvwx")
            .arg(key)
            .output()
            .expect("run the offline preflight")
    };
    let planner = root.join("templates/planner");
    let key = "pilot-aaaaaaaaaaaaaaa2";
    let output = run(&planner, key);
    assert!(output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let scope = format!(
        "atproto space:social.crate.planner.notebook?skey={key}&action=read_self&action=create&collection=social.crate.planner.reflection"
    );
    assert_eq!(
        result,
        serde_json::json!({
            "space": format!("at:space/did:plc:abcdefghijklmnopqrstuvwx/social.crate.planner.notebook/{key}"),
            "browserPdsScope": scope,
            "agentPdsScope": scope,
        }),
    );
    assert!(!run(&planner, "self").status.success());
    assert!(
        !run(&root.join("templates/meal-planner"), key)
            .status
            .success()
    );
}

#[test]
fn pilot_maintenance_refuses_self_install_and_unconfirmed_cleanup() {
    let package = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
    let run = |key: &str, operation: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_crate-projects"))
            .arg("dev")
            .arg(&package)
            .args([
                "https://unused.invalid",
                "did:plc:abcdefghijklmnopqrstuvwx",
                "--pilot-space-key",
                key,
            ])
            .args(operation)
            .output()
            .expect("run the pilot maintenance preflight");
        assert!(!output.status.success());
        String::from_utf8(output.stderr).unwrap()
    };
    let delete = ["delete", "social.crate.planner.reflection", "3n3fcnd4gwppi"];
    assert!(run("self", &delete).contains("pilot-"));
    assert!(run("pilot-aaaaaaaaaaaaaaa2", &["install"]).contains("pilot maintenance"));
    assert!(run("pilot-aaaaaaaaaaaaaaa2", &delete).contains("interactive terminal"));
}
