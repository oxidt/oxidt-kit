use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderValue, Request, StatusCode},
};
use oxidt_agent::{
    Agent, AuthError, HttpConfig, Principal, RegistrationError, Skill, TextResource,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const SKILL_MD: &str = "---\nname: notes-helper\ndescription: How to use the notes tools.\n---\n\n# Notes\n\n1. list_notes\n";

fn agent() -> Agent {
    let mut agent = Agent::new().with_instructions("Call list_notes first.");
    agent
        .add_resource(TextResource::new(
            "docs://notes/limits.md",
            "limits",
            "text/markdown",
            "At most 100 notes.",
        ))
        .unwrap();
    agent
        .add_skill(
            Skill::from_files([("SKILL.md", SKILL_MD), ("roles/editor.md", "# Editor")]).unwrap(),
        )
        .unwrap();
    agent
}

fn app(agent: Agent) -> Router {
    oxidt_agent::router(
        Arc::new(agent),
        HttpConfig {
            allowed_hosts: vec!["localhost".into()],
            allowed_origins: vec![],
            www_authenticate: HeaderValue::from_static("Bearer"),
        },
        |headers| async move {
            match headers.get("authorization").and_then(|h| h.to_str().ok()) {
                Some("Bearer alice") => Ok(Principal {
                    user_id: "alice".into(),
                    tenant_id: "t".into(),
                    client_id: "c".into(),
                    grant_id: "g".into(),
                    permissions: Default::default(),
                }),
                _ => Err(AuthError::Unauthorized),
            }
        },
    )
}

async fn call(
    app: &Router,
    token: Option<&str>,
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-method", method)
        .header("mcp-protocol-version", "2025-11-25");
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let res = app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn initialize_carries_instructions_and_the_skills_capability() {
    let app = app(agent());
    let (status, body) = call(&app, Some("alice"), "initialize", json!({
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"},
    }))
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["instructions"], "Call list_notes first.");
    let caps = &body["result"]["capabilities"];
    assert!(
        caps["resources"].is_object() && caps["tools"].is_object(),
        "{caps}"
    );
    assert!(
        caps["extensions"]["io.modelcontextprotocol/skills"].is_object(),
        "{caps}"
    );

    // Without resources or instructions nothing new is advertised.
    let (_, body) = call(&self::app(Agent::new()), Some("alice"), "initialize", json!({
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"},
    }))
    .await;
    assert!(body["result"].get("instructions").is_none());
    assert!(body["result"]["capabilities"].get("resources").is_none());
}

#[tokio::test]
async fn resources_and_skills_are_listed_and_read_by_authenticated_clients() {
    let app = app(agent());
    let (status, _) = call(&app, None, "resources/list", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (_, body) = call(&app, Some("alice"), "resources/list", json!({})).await;
    let uris: Vec<&str> = body["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert_eq!(
        uris,
        [
            "docs://notes/limits.md",
            "skill://notes-helper/SKILL.md",
            "skill://notes-helper/roles/editor.md"
        ]
    );
    let (_, body) = call(
        &app,
        Some("alice"),
        "resources/read",
        json!({"uri": "skill://notes-helper/SKILL.md"}),
    )
    .await;
    let contents = &body["result"]["contents"][0];
    assert_eq!(contents["text"], SKILL_MD);
    assert_eq!(contents["mimeType"], "text/markdown");
    let (_, body) = call(
        &app,
        Some("alice"),
        "resources/read",
        json!({"uri": "skill://other/SKILL.md"}),
    )
    .await;
    assert!(body["error"].is_object(), "{body}");

    let (_, body) = call(&app, Some("alice"), "skills/list", json!({})).await;
    let skill = &body["result"]["skills"][0];
    assert_eq!(skill["uri"], "skill://notes-helper/SKILL.md");
    assert_eq!(skill["frontmatter"]["name"], "notes-helper");
    assert_eq!(skill["resources"].as_array().unwrap().len(), 2);
    assert!(
        skill["resources"][0]["digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    let (_, body) = call(
        &app,
        Some("alice"),
        "skills/get",
        json!({"uri": "skill://notes-helper/SKILL.md"}),
    )
    .await;
    assert_eq!(
        body["result"]["skill"]["frontmatter"]["description"], "How to use the notes tools.",
        "{body}"
    );
}

#[test]
fn duplicate_resources_are_refused() {
    let mut agent = agent();
    let r = TextResource::new("docs://notes/limits.md", "limits", "text/plain", "x");
    assert!(matches!(
        agent.add_resource(r),
        Err(RegistrationError::DuplicateResource(_))
    ));
    let again = Skill::from_files([("SKILL.md", SKILL_MD)]).unwrap();
    assert!(matches!(
        agent.add_skill(again),
        Err(RegistrationError::DuplicateResource(_))
    ));
}

#[tokio::test]
async fn router_at_mounts_the_endpoint_on_another_path() {
    let app = oxidt_agent::router_at(
        "/mcp/agent",
        Arc::new(agent()),
        HttpConfig {
            allowed_hosts: vec!["localhost".into()],
            allowed_origins: vec![],
            www_authenticate: HeaderValue::from_static("Bearer"),
        },
        |_| async {
            Ok(Principal {
                user_id: "alice".into(),
                tenant_id: "t".into(),
                client_id: "c".into(),
                grant_id: "g".into(),
                permissions: Default::default(),
            })
        },
    );
    let list = |uri: &'static str| {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-method", "tools/list")
            .header("mcp-protocol-version", "2025-11-25")
            .body(Body::from(
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
                    .to_string(),
            ))
            .unwrap()
    };
    let res = app.clone().oneshot(list("/mcp/agent")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app.clone().oneshot(list("/mcp")).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}
