use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    path::Path,
};

use serde::Deserialize;
use serde_json::Value;

use crate::{
    TemplateManifest, check_record_type, is_nsid,
    package_files::PackageDirectory,
    schema::{RecordSchema, Schema},
};

/// A checked package and its collection-scoped record validator.
#[derive(Debug)]
pub struct TemplatePackage {
    manifest: TemplateManifest,
    records: BTreeMap<String, RecordSchema>,
    files: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Lexicon {
    lexicon: u32,
    id: String,
    defs: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Definition {
    Space {
        key: String,
        collections: Vec<String>,
        #[serde(rename = "title")]
        _title: Option<String>,
        #[serde(rename = "title:lang")]
        _localized_titles: Option<BTreeMap<String, String>>,
        #[serde(rename = "description")]
        _description: Option<String>,
    },
    Record {
        key: String,
        record: Schema,
        #[serde(rename = "description")]
        _description: Option<String>,
    },
}

impl TemplatePackage {
    /// Load template.json, AGENT.md, and the declared Lexicons from a local directory.
    pub fn load(root: &Path) -> Result<Self, String> {
        let root = PackageDirectory::open(root)?;
        let manifest_text = root.required_file(OsStr::new("template.json"), "template.json")?;
        let manifest = TemplateManifest::parse(&manifest_text)
            .map_err(|error| format!("template.json: {error}"))?;
        let agent = root.required_file(OsStr::new("AGENT.md"), "AGENT.md")?;
        if agent.trim().is_empty() {
            return Err("AGENT.md must contain agent guidance".into());
        }
        let mut files = BTreeMap::from([
            ("template.json".into(), manifest_text),
            ("AGENT.md".into(), agent),
        ]);
        let lexicons = root
            .subdirectory("lexicons")?
            .ok_or("lexicons directory is missing")?;
        let space_type = &manifest.space_type;
        let (definition, helpers) = load_definition(&lexicons, space_type, &mut files)?;
        let Definition::Space {
            key, collections, ..
        } = definition
        else {
            return Err(format!(
                "{space_type}: defs.main must be a space declaration"
            ));
        };
        if !helpers.is_empty() {
            return Err(format!("{space_type}: unexpected space helper definitions"));
        }
        validate_key(space_type, &key)?;
        let declared: BTreeSet<_> = collections.iter().map(String::as_str).collect();
        if declared.len() != collections.len() {
            return Err(format!("{space_type}: duplicate space collection"));
        }
        for collection in &declared {
            if !manifest.collections.contains_key(*collection) {
                return Err(format!("{space_type}: undeclared collection {collection}"));
            }
        }

        let mut records = BTreeMap::new();
        for collection in manifest.collections.keys() {
            if !declared.contains(collection.as_str()) {
                return Err(format!(
                    "{space_type}: missing manifest collection {collection}"
                ));
            }
            let (definition, helpers) = load_definition(&lexicons, collection, &mut files)?;
            let Definition::Record { key, record, .. } = definition else {
                return Err(format!(
                    "{collection}: defs.main must be a record declaration"
                ));
            };
            validate_key(collection, &key)?;
            let record = RecordSchema::new(record, helpers, collection)?;
            records.insert(collection.clone(), record);
        }

        if let Some(readme) = root.file(OsStr::new("README.md"), "README.md")? {
            files.insert("README.md".into(), readme);
        }
        if let Some(skills) = root.subdirectory("skills")? {
            for name in skills.skill_directories()? {
                let skill = skills
                    .subdirectory(&name)?
                    .ok_or_else(|| format!("missing skill directory {name}"))?;
                let label = format!("skills/{name}/SKILL.md");
                let body = skill.required_file(OsStr::new("SKILL.md"), &label)?;
                files.insert(label, body);
            }
        }
        let package = Self {
            manifest,
            records,
            files,
        };
        for (collection, spec) in &package.manifest.collections {
            for (index, example) in spec.examples.iter().enumerate() {
                package.records[collection].validate(
                    example,
                    &format!("collections.{collection}.examples[{index}]"),
                )?;
            }
        }
        Ok(package)
    }

    pub fn manifest(&self) -> &TemplateManifest {
        &self.manifest
    }

    /// Files captured through the checked package root. Validation and MCP
    /// resources use these same bytes for the manifest and Lexicons.
    pub fn files(&self) -> &BTreeMap<String, String> {
        &self.files
    }

    /// Validate an individual record against a collection declared by this package.
    pub fn validate_record(&self, collection: &str, record: &Value) -> Result<(), String> {
        let schema = self
            .records
            .get(collection)
            .ok_or_else(|| format!("undeclared collection {collection}"))?;
        let record = record.as_object().ok_or("record must be an object")?;
        check_record_type(collection, record).map_err(|error| format!("record.{error}"))?;
        schema.validate(record, "record")
    }
}

fn load_definition(
    lexicons: &PackageDirectory,
    nsid: &str,
    files: &mut BTreeMap<String, String>,
) -> Result<(Definition, BTreeMap<String, Value>), String> {
    // Manifest NSIDs are validated before they can become path components.
    debug_assert!(is_nsid(nsid));
    let name = format!("{nsid}.json");
    let path = format!("lexicons/{name}");
    let text = lexicons.required_file(OsStr::new(&name), &path)?;
    let mut lexicon: Lexicon =
        serde_json::from_str(&text).map_err(|error| format!("{path}: {error}"))?;
    files.insert(path, text);
    if lexicon.lexicon != 1 {
        return Err(format!("{nsid}: lexicon version must be 1"));
    }
    if lexicon.id != nsid {
        return Err(format!("{nsid}: lexicon id must equal {nsid}"));
    }
    let main = lexicon
        .defs
        .remove("main")
        .ok_or_else(|| format!("{nsid}: missing defs.main"))?;
    let definition =
        serde_json::from_value(main).map_err(|error| format!("{nsid}.defs.main: {error}"))?;
    Ok((definition, lexicon.defs))
}

fn validate_key(nsid: &str, key: &str) -> Result<(), String> {
    let valid = match key {
        "any" | "tid" | "nsid" => true,
        _ => key.strip_prefix("literal:").is_some_and(|value| {
            !value.is_empty()
                && value.len() <= 512
                && !matches!(value, "." | "..")
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._~:-".contains(&byte))
        }),
    };
    if !valid {
        return Err(format!("{nsid}: unsupported or invalid defs.main.key"));
    }
    Ok(())
}

impl TemplateManifest {
    pub fn load_file(path: &Path) -> Result<Self, String> {
        let name = path.file_name().ok_or("expected a manifest file name")?;
        let parent = path
            .parent()
            .filter(|root| !root.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = PackageDirectory::open(parent)?;
        Self::parse(&directory.required_file(name, &path.display().to_string())?)
    }
}
