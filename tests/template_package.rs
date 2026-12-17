use std::{
    fs,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use crate_projects::TemplatePackage;
use tempfile::TempDir;

const INDEPENDENT: &str = "tests/fixtures/independent";
const SPACE: &str = "org.independent-publisher.reading.library";
const COLLECTION: &str = "org.example.books.readingEntry";

fn root(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn altered_package(file: &str, edit: impl FnOnce(&mut Value)) -> TempDir {
    let source = root(INDEPENDENT);
    let copy = TempDir::new().unwrap();
    fs::create_dir(copy.path().join("lexicons")).unwrap();
    for name in [
        "template.json",
        "AGENT.md",
        &format!("lexicons/{SPACE}.json"),
        &format!("lexicons/{COLLECTION}.json"),
    ] {
        fs::copy(source.join(name), copy.path().join(name)).unwrap();
    }
    let path = copy.path().join(file);
    let mut json = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    edit(&mut json);
    fs::write(path, serde_json::to_vec(&json).unwrap()).unwrap();
    copy
}

#[test]
fn validates_all_planner_collections() {
    let package = TemplatePackage::load(&root("templates/planner")).unwrap();
    assert_eq!(
        package.manifest().space_type,
        "social.crate.planner.notebook"
    );
    assert_eq!(package.manifest().collections.len(), 14);
    let error = package.validate_record(
        "social.crate.planner.checkin",
        &json!({"$type": "social.crate.planner.checkin", "year": 2027, "energy": 11, "feeling": "Good"}),
    ).unwrap_err();
    assert!(
        error.contains("record.energy: value must be at most 10"),
        "{error}"
    );
}

#[test]
fn accepts_independent_namespace_and_restricts_record_writes() {
    let package = TemplatePackage::load(&root(INDEPENDENT)).unwrap();
    assert_eq!(package.manifest().space_type, SPACE);
    let valid = json!({"$type": COLLECTION, "title": "An example"});
    package.validate_record(COLLECTION, &valid).unwrap();
    let error = package
        .validate_record("org.example.books.otherEntry", &valid)
        .unwrap_err();
    assert!(error.contains("undeclared collection"));
    let error = package
        .validate_record(COLLECTION, &json!({"$type": "social.crate.planner.goal"}))
        .unwrap_err();
    assert!(error.contains("record.$type"));
}

#[test]
fn reports_example_field_errors() {
    for (example, expected) in [
        (json!({"$type": COLLECTION}), "required property is missing"),
        (
            json!({"$type": COLLECTION, "title": 3}),
            "expected a string",
        ),
        (
            json!({"$type": COLLECTION, "title": "é".repeat(61)}),
            "at most 120",
        ),
    ] {
        let package = altered_package("template.json", |doc| {
            doc["collections"][COLLECTION]["examples"][0] = example;
        });
        let error = TemplatePackage::load(package.path()).unwrap_err();
        assert!(
            error.contains(&format!("collections.{COLLECTION}.examples[0].title")),
            "{error}"
        );
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn rejects_invalid_manifests_before_resolving_files() {
    for (field, value) in [
        ("id", json!("bad/id")),
        ("version", json!("1.2")),
        ("spaceType", json!("org.example.*")),
        ("spaceType", json!("1org.example.space")),
        ("spaceType", json!("org.example../space")),
    ] {
        let package = altered_package("template.json", |doc| doc[field] = value);
        let error = TemplatePackage::load(package.path()).unwrap_err();
        assert!(
            error.contains(&format!("template.json: {field}")),
            "{error}"
        );
    }
}

#[test]
fn rejects_collection_drift_between_space_and_manifest() {
    for (values, expected) in [
        (json!([]), "missing manifest collection"),
        (
            json!([COLLECTION, COLLECTION]),
            "duplicate space collection",
        ),
        (
            json!([COLLECTION, "org.example.books.otherEntry"]),
            "undeclared collection",
        ),
    ] {
        let package = altered_package(&format!("lexicons/{SPACE}.json"), |doc| {
            doc["defs"]["main"]["collections"] = values;
        });
        let error = TemplatePackage::load(package.path()).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn rejects_missing_or_incompatible_lexicons() {
    let file = format!("lexicons/{COLLECTION}.json");
    let package = altered_package("template.json", |_| {});
    fs::remove_file(package.path().join(&file)).unwrap();
    let error = TemplatePackage::load(package.path()).unwrap_err();
    assert!(error.contains(&file), "{error}");

    for (key, value, expected) in [
        (
            "id",
            json!("org.example.books.otherEntry"),
            "lexicon id must equal",
        ),
        ("lexicon", json!(2), "lexicon version must be 1"),
        (
            "defs",
            json!({"main": {"type": "space", "key": "any", "collections": []}}),
            "must be a record declaration",
        ),
        (
            "defs",
            json!({"main": {"type": "record", "key": "tid", "record": {
                "type": "object", "properties": {"title": {"type": "string", "format": "uri"}}
            }}}),
            "unknown field",
        ),
    ] {
        let package = altered_package(&file, |doc| doc[key] = value);
        let error = TemplatePackage::load(package.path()).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn rejects_unresolved_local_schema_references() {
    let package = altered_package(&format!("lexicons/{COLLECTION}.json"), |doc| {
        doc["defs"]["main"]["record"]["properties"]["title"] =
            json!({"type": "ref", "ref": "#missing"});
    });
    let error = TemplatePackage::load(package.path()).unwrap_err();
    assert!(
        error.contains("properties.title.ref: missing or unsupported definition #missing"),
        "{error}"
    );
}

#[test]
fn package_rejects_symlinked_files_directories_and_special_files() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("document"), "outside package").unwrap();
    for relative in [
        "template.json",
        "AGENT.md",
        "README.md",
        &format!("lexicons/{SPACE}.json"),
        &format!("lexicons/{COLLECTION}.json"),
    ] {
        let package = altered_package("template.json", |_| {});
        let path = package.path().join(relative);
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        symlink(outside.path().join("document"), path).unwrap();
        let error = TemplatePackage::load(package.path()).unwrap_err();
        assert!(
            error.contains(relative) && error.contains("regular package file"),
            "{error}"
        );
    }

    let package = altered_package("template.json", |_| {});
    fs::rename(
        package.path().join("lexicons"),
        outside.path().join("lexicons"),
    )
    .unwrap();
    symlink(
        outside.path().join("lexicons"),
        package.path().join("lexicons"),
    )
    .unwrap();
    assert!(
        TemplatePackage::load(package.path())
            .unwrap_err()
            .contains("expected a package directory")
    );

    let package = altered_package("template.json", |_| {});
    let path = package.path().join("AGENT.md");
    fs::remove_file(&path).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        TemplatePackage::load(package.path())
            .unwrap_err()
            .contains("expected a regular package file")
    );
}

#[test]
fn validator_rejects_escaped_skill_file() {
    use std::os::unix::fs::symlink;

    let package = altered_package("template.json", |_| {});
    let outside = TempDir::new().unwrap();
    let outside_file = outside.path().join("SKILL.md");
    fs::write(&outside_file, "outside package").unwrap();
    fs::create_dir_all(package.path().join("skills/ritual")).unwrap();
    symlink(outside_file, package.path().join("skills/ritual/SKILL.md")).unwrap();
    let error = TemplatePackage::load(package.path()).unwrap_err();
    assert!(
        error.contains("skills/ritual/SKILL.md") && error.contains("regular package file"),
        "{error}"
    );
}
