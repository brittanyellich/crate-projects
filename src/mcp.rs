use std::{collections::BTreeMap, path::Path, sync::Arc};

use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, GetPromptRequestParams,
        GetPromptResponse, GetPromptResult, ListPromptsResult, ListResourcesResult,
        ListToolsResult, PaginatedRequestParams, Prompt, PromptMessage, ReadResourceRequestParams,
        ReadResourceResponse, ReadResourceResult, Resource, ResourceContents, Role,
        ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
    },
    service::RequestContext,
};
use serde_json::{Value, json};

use crate_projects::TemplatePackage;

const AGENT_GUIDE: &str = include_str!("../docs/mcp-agent-guide.md");

#[derive(Default)]
pub(crate) struct Catalog {
    templates: BTreeMap<String, Template>,
    resources: BTreeMap<String, (Resource, String)>,
    prompts: BTreeMap<String, (Prompt, String)>,
}

struct Template {
    manifest: Value,
    resources: Vec<String>,
    prompts: Vec<String>,
}

impl Catalog {
    pub(crate) fn load(roots: &[impl AsRef<Path>]) -> Result<Self, String> {
        let mut catalog = Self::default();
        for root in roots {
            let root = root.as_ref();
            let package = TemplatePackage::load(root)?;
            catalog.add_package(&package)?;
        }
        Ok(catalog)
    }

    pub(crate) fn add_package(&mut self, package: &TemplatePackage) -> Result<(), String> {
        let id = &package.manifest().id;
        if self.templates.contains_key(id) {
            return Err(format!("duplicate template ID {id}"));
        }
        let files = package.files();
        let mut template = Template {
            manifest: serde_json::from_str(&files["template.json"])
                .map_err(|error| format!("template.json: {error}"))?,
            resources: Vec::new(),
            prompts: Vec::new(),
        };
        for (path, body) in files {
            let uri = format!("space-templates://{id}/{path}");
            let mime = if path.ends_with(".json") {
                "application/json"
            } else {
                "text/markdown"
            };
            let resource = Resource::new(&uri, path).with_mime_type(mime);
            self.resources.insert(uri.clone(), (resource, body.clone()));
            template.resources.push(uri);
            if let Some(name) = path
                .strip_prefix("skills/")
                .and_then(|path| path.strip_suffix("/SKILL.md"))
            {
                let prompt_name = format!("{id}/{name}");
                let prompt = Prompt::new(
                    prompt_name.clone(),
                    Some(format!("Guide the {name} ritual for {id}.")),
                    None,
                );
                self.prompts
                    .insert(prompt_name.clone(), (prompt, body.clone()));
                template.prompts.push(prompt_name);
            }
        }
        self.templates.insert(id.clone(), template);
        Ok(())
    }
}

impl ServerHandler for Catalog {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_prompts()
                .build(),
        )
        .with_instructions(AGENT_GUIDE)
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let make_tool = |name, description, schema: Value| {
            Tool::new(
                name,
                description,
                Arc::new(
                    schema
                        .as_object()
                        .expect("tool input schema is an object")
                        .clone(),
                ),
            )
            .with_annotations(ToolAnnotations::new().read_only(true))
        };
        Ok(ListToolsResult::with_all_items(vec![
            make_tool(
                "list_templates",
                "List loaded, validated template packages.",
                json!({"type":"object","additionalProperties":false}),
            ),
            make_tool(
                "describe_template",
                "Read a template manifest, collection examples, resource URIs, and prompt names.",
                json!({
                    "type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false
                }),
            ),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args = request.arguments.unwrap_or_default();
        let value = match request.name.as_ref() {
            "list_templates" if args.is_empty() => json!({
                "templates": self.templates.iter().map(|(id, template)| json!({
                    "id": id, "version": template.manifest["version"], "spaceType": template.manifest["spaceType"],
                    "policy": template.manifest["policy"],
                })).collect::<Vec<_>>()
            }),
            "describe_template" if args.len() == 1 => {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| McpError::invalid_params("expected a template id", None))?;
                let template = self
                    .templates
                    .get(id)
                    .ok_or_else(|| McpError::invalid_params("unknown template id", None))?;
                json!({"manifest": template.manifest, "resources": template.resources, "prompts": template.prompts})
            }
            "list_templates" | "describe_template" => {
                return Err(McpError::invalid_params("unexpected tool arguments", None));
            }
            _ => return Err(McpError::invalid_params("unknown tool", None)),
        };
        Ok(CallToolResult::structured(value).into())
    }

    async fn list_resources(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult::with_all_items(
            self.resources
                .values()
                .map(|(resource, _)| resource.clone())
                .collect(),
        ))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let (resource, body) = self
            .resources
            .get(&request.uri)
            .ok_or_else(|| McpError::resource_not_found("unknown template resource", None))?;
        let content = ResourceContents::text(body, &resource.uri)
            .with_mime_type(resource.mime_type.as_deref().unwrap_or("text/plain"));
        Ok(ReadResourceResult::new(vec![content]).into())
    }

    async fn list_prompts(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        Ok(ListPromptsResult::with_all_items(
            self.prompts
                .values()
                .map(|(prompt, _)| prompt.clone())
                .collect(),
        ))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        if request.arguments.is_some_and(|args| !args.is_empty()) {
            return Err(McpError::invalid_params(
                "this prompt takes no arguments",
                None,
            ));
        }
        let (_, body) = self
            .prompts
            .get(&request.name)
            .ok_or_else(|| McpError::invalid_params("unknown template prompt", None))?;
        Ok(GetPromptResult::new(vec![PromptMessage::new_text(Role::User, body)]).into())
    }
}

pub async fn run(roots: &[impl AsRef<Path>]) -> Result<(), String> {
    let running = Catalog::load(roots)?
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|error| error.to_string())?;
    running.waiting().await.map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn catalog_uses_the_checked_package_snapshot() {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/independent");
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("lexicons")).unwrap();
        for name in ["template.json", "AGENT.md"] {
            fs::copy(source.join(name), root.path().join(name)).unwrap();
        }
        for file in fs::read_dir(source.join("lexicons")).unwrap() {
            let file = file.unwrap();
            fs::copy(
                file.path(),
                root.path().join("lexicons").join(file.file_name()),
            )
            .unwrap();
        }
        let package = TemplatePackage::load(root.path()).unwrap();
        fs::write(
            root.path().join("template.json"),
            "changed after validation",
        )
        .unwrap();
        let mut catalog = Catalog::default();
        catalog.add_package(&package).unwrap();
        assert_eq!(
            catalog.resources["space-templates://reading-list/template.json"].1,
            package.files()["template.json"]
        );
        assert_eq!(
            catalog.templates["reading-list"].manifest["id"],
            "reading-list"
        );
    }
}
