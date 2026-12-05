use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

use serde_json::{Value, json};

struct Client {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    id: u64,
}

impl Client {
    fn start() -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_crate-projects"))
            .arg("mcp")
            .arg(root.join("templates/planner"))
            .arg(root.join("tests/fixtures/independent"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("launch MCP stdio server");
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
            id: 0,
        }
    }

    fn send(&mut self, request: &Value) {
        writeln!(self.input, "{request}").unwrap();
        self.input.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(&json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}));
        let mut line = String::new();
        assert!(
            self.output.read_line(&mut line).unwrap() > 0,
            "stdio server exited"
        );
        let response: Value = serde_json::from_str(&line).expect("stdout is MCP-only JSON-RPC");
        assert_eq!(response["id"], self.id);
        response
    }

    fn result(&mut self, method: &str, params: Value) -> Value {
        let response = self.request(method, params);
        response
            .get("result")
            .unwrap_or_else(|| panic!("unexpected response: {response}"))
            .clone()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn planner_is_discoverable_by_a_fresh_stdio_client() {
    let mut client = Client::start();
    let init = client.result(
        "initialize",
        json!({
            "protocolVersion":"2025-11-25",
            "capabilities":{},
            "clientInfo":{"name":"space-templates-test","version":"1"}
        }),
    );
    assert!(
        init["instructions"]
            .as_str()
            .unwrap()
            .contains("describe_template")
    );
    for capability in ["tools", "resources", "prompts"] {
        assert!(init["capabilities"][capability].is_object());
    }
    client.send(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));

    let tools = client.result("tools/list", json!({}));
    let names: Vec<_> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["list_templates", "describe_template"]);
    let listed = client.result("tools/call", json!({"name":"list_templates"}));
    let templates = listed["structuredContent"]["templates"].as_array().unwrap();
    assert_eq!(templates.len(), 2);
    assert!(
        templates
            .iter()
            .any(|template| template["id"] == "reading-list")
    );

    let described = client.result(
        "tools/call",
        json!({"name":"describe_template","arguments":{"id":"planner"}}),
    );
    let manifest = &described["structuredContent"]["manifest"];
    let collection = "social.crate.planner.goal";
    let example = &manifest["collections"][collection]["examples"][0];
    assert_eq!(example["$type"], collection);

    let resources = client.result("resources/list", json!({}));
    let goal_uri = format!("space-templates://planner/lexicons/{collection}.json");
    assert!(
        resources["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|resource| resource["uri"] == goal_uri)
    );
    let resource = client.result("resources/read", json!({"uri":goal_uri}));
    let lexicon: Value =
        serde_json::from_str(resource["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(lexicon["id"], collection);
    assert_eq!(lexicon["defs"]["main"]["type"], "record");

    let prompts = client.result("prompts/list", json!({}));
    assert_eq!(prompts["prompts"].as_array().unwrap().len(), 11);
    let prompt = client.result("prompts/get", json!({"name":"planner/weekly-review"}));
    assert!(
        prompt["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("Start with wins")
    );

    for (method, params) in [
        (
            "resources/read",
            json!({"uri":"space-templates://planner/../../Cargo.toml"}),
        ),
        (
            "tools/call",
            json!({"name":"describe_template","arguments":{"id":"unknown"}}),
        ),
        ("tools/call", json!({"name":"create_record"})),
        ("prompts/get", json!({"name":"planner/missing"})),
    ] {
        assert!(client.request(method, params)["error"].is_object());
    }
}
