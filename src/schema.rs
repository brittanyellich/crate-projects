use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Map, Value};

/// The Lexicon v1 types used by the initial packages.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Schema {
    Ref {
        #[serde(rename = "ref")]
        target: String,
        #[serde(rename = "description")]
        _description: Option<String>,
    },
    Object {
        #[serde(default)]
        required: Vec<String>,
        properties: BTreeMap<String, Schema>,
        #[serde(rename = "description")]
        _description: Option<String>,
    },
    Array {
        items: Box<Schema>,
        #[serde(rename = "minLength")]
        min_length: Option<usize>,
        #[serde(rename = "maxLength")]
        max_length: Option<usize>,
        #[serde(rename = "description")]
        _description: Option<String>,
    },
    String {
        #[serde(rename = "enum")]
        values: Option<Vec<String>>,
        #[serde(rename = "minLength")]
        min_length: Option<usize>,
        #[serde(rename = "maxLength")]
        max_length: Option<usize>,
        #[serde(rename = "description")]
        _description: Option<String>,
    },
    Integer {
        minimum: Option<i64>,
        maximum: Option<i64>,
        #[serde(rename = "description")]
        _description: Option<String>,
    },
    Boolean {
        #[serde(rename = "description")]
        _description: Option<String>,
    },
}

#[derive(Debug)]
pub(crate) struct RecordSchema {
    record: Schema,
    helpers: BTreeMap<String, Schema>,
}

impl RecordSchema {
    pub(crate) fn new(
        record: Schema,
        helpers: BTreeMap<String, Value>,
        collection: &str,
    ) -> Result<Self, String> {
        let mut parsed = BTreeMap::new();
        for (name, value) in helpers {
            let schema = serde_json::from_value(value)
                .map_err(|error| format!("{collection}.defs.{name}: {error}"))?;
            if !matches!(schema, Schema::Object { .. }) {
                return Err(format!(
                    "{collection}.defs.{name}: expected an object definition"
                ));
            }
            parsed.insert(format!("#{name}"), schema);
        }
        let schema = Self {
            record,
            helpers: parsed,
        };
        schema
            .record
            .check_object(&format!("{collection}.defs.main.record"), &schema.helpers)?;
        for (name, helper) in &schema.helpers {
            helper.check_object(&format!("{collection}.defs{name}"), &schema.helpers)?;
        }
        Ok(schema)
    }

    pub(crate) fn validate(&self, record: &Map<String, Value>, path: &str) -> Result<(), String> {
        self.record.validate_object(record, path, &self.helpers)
    }
}

impl Schema {
    fn check_object(&self, path: &str, helpers: &BTreeMap<String, Schema>) -> Result<(), String> {
        let Self::Object {
            required,
            properties,
            ..
        } = self
        else {
            return Err(format!("{path}: expected an object schema"));
        };
        if required.iter().collect::<BTreeSet<_>>().len() != required.len() {
            return Err(format!("{path}.required: duplicate property"));
        }
        for name in required {
            if !properties.contains_key(name) {
                return Err(format!("{path}.required: undefined property {name}"));
            }
        }
        for (name, schema) in properties {
            schema.check_field(&format!("{path}.properties.{name}"), helpers, true)?;
        }
        Ok(())
    }

    fn check_field(
        &self,
        path: &str,
        helpers: &BTreeMap<String, Schema>,
        allow_array: bool,
    ) -> Result<(), String> {
        match self {
            Self::Object { .. } => {
                return Err(format!("{path}: use a local ref for nested objects"));
            }
            Self::Ref { target, .. } => {
                if !helpers.contains_key(target) {
                    return Err(format!(
                        "{path}.ref: missing or unsupported definition {target}"
                    ));
                }
            }
            Self::Array {
                items,
                min_length,
                max_length,
                ..
            } => {
                check_bounds(*min_length, *max_length, path)?;
                if !allow_array {
                    return Err(format!("{path}: nested array schemas are unsupported"));
                }
                items.check_field(&format!("{path}.items"), helpers, false)?;
            }
            Self::String {
                min_length,
                max_length,
                ..
            } => {
                check_bounds(*min_length, *max_length, path)?;
            }
            Self::Integer {
                minimum, maximum, ..
            } => check_bounds(*minimum, *maximum, path)?,
            Self::Boolean { .. } => {}
        }
        Ok(())
    }

    fn validate(
        &self,
        value: &Value,
        path: &str,
        helpers: &BTreeMap<String, Schema>,
    ) -> Result<(), String> {
        match self {
            Self::Ref { target, .. } => helpers[target].validate(value, path, helpers)?,
            Self::Object { .. } => {
                let object = value
                    .as_object()
                    .ok_or_else(|| format!("{path}: expected an object"))?;
                self.validate_object(object, path, helpers)?;
            }
            Self::Array {
                items,
                min_length,
                max_length,
                ..
            } => {
                let array = value
                    .as_array()
                    .ok_or_else(|| format!("{path}: expected an array"))?;
                validate_bounds(array.len(), *min_length, *max_length, path, "item count")?;
                for (index, item) in array.iter().enumerate() {
                    items.validate(item, &format!("{path}[{index}]"), helpers)?;
                }
            }
            Self::String {
                values,
                min_length,
                max_length,
                ..
            } => {
                let string = value
                    .as_str()
                    .ok_or_else(|| format!("{path}: expected a string"))?;
                validate_bounds(
                    string.len(),
                    *min_length,
                    *max_length,
                    path,
                    "UTF-8 byte length",
                )?;
                if values
                    .as_ref()
                    .is_some_and(|values| !values.iter().any(|value| value == string))
                {
                    return Err(format!("{path}: value is outside the declared enum"));
                }
            }
            Self::Integer {
                minimum, maximum, ..
            } => {
                let number = value
                    .as_i64()
                    .ok_or_else(|| format!("{path}: expected a signed integer"))?;
                validate_bounds(number, *minimum, *maximum, path, "value")?;
            }
            Self::Boolean { .. } => {
                if !value.is_boolean() {
                    return Err(format!("{path}: expected a boolean"));
                }
            }
        }
        Ok(())
    }

    fn validate_object(
        &self,
        object: &Map<String, Value>,
        path: &str,
        helpers: &BTreeMap<String, Schema>,
    ) -> Result<(), String> {
        let Self::Object {
            required,
            properties,
            ..
        } = self
        else {
            return Err(format!("{path}: expected an object schema"));
        };
        for name in required {
            if !object.contains_key(name) {
                return Err(format!("{path}.{name}: required property is missing"));
            }
        }
        for (name, schema) in properties {
            if let Some(value) = object.get(name) {
                schema.validate(value, &format!("{path}.{name}"), helpers)?;
            }
        }
        Ok(())
    }
}

fn check_bounds<T: Ord>(min: Option<T>, max: Option<T>, path: &str) -> Result<(), String> {
    if min.zip(max).is_some_and(|(min, max)| min > max) {
        return Err(format!("{path}: minimum exceeds maximum"));
    }
    Ok(())
}

fn validate_bounds<T: Ord + std::fmt::Display>(
    value: T,
    min: Option<T>,
    max: Option<T>,
    path: &str,
    measure: &str,
) -> Result<(), String> {
    if let Some(min) = min.filter(|min| &value < min) {
        return Err(format!("{path}: {measure} must be at least {min}"));
    }
    if let Some(max) = max.filter(|max| &value > max) {
        return Err(format!("{path}: {measure} must be at most {max}"));
    }
    Ok(())
}
