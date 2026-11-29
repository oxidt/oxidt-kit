//! Embedded MCP access. The host authenticates; capabilities enforce agent permissions;
//! application services still enforce resource ownership and business rules.

#[cfg(feature = "durable")]
pub mod durable;
mod http;
mod resources;

#[cfg(feature = "topcoat")]
pub use http::topcoat_route;
pub use http::{AuthError, HttpConfig, router, router_at};
pub use oxidt_agent_core::{AccessError, Approval, Capability, Effect, Principal};
pub use resources::{Skill, TextResource, body as markdown_body, frontmatter};

use std::{collections::BTreeMap, future::Future, pin::Pin, sync::Arc};

use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, GetSkillRequestParams,
        GetSkillResult, Implementation, ListResourcesResult, ListSkillsResult, ListToolsResult,
        PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse,
        ReadResourceResult, ResourceContents, ServerCapabilities, ServerConfig, Tool,
        ToolAnnotations,
    },
    service::RequestContext,
};
use schemars::JsonSchema;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tracing::Instrument;

type Invocation = Pin<Box<dyn Future<Output = Result<Value, ToolError>> + Send>>;
type Handler = dyn Fn(Principal, Value) -> Invocation + Send + Sync;

struct Entry {
    capability: Capability,
    tool: Tool,
    handler: Box<Handler>,
}

/// A startup-built registry. Freeze it in an `Arc` when mounting the router.
#[derive(Default)]
pub struct Agent {
    entries: BTreeMap<String, Entry>,
    instructions: Option<String>,
    resources: BTreeMap<String, TextResource>,
    skills: Vec<Skill>,
}

impl Agent {
    pub fn new() -> Self {
        Self::default()
    }

    /// Server `instructions` in the MCP `initialize` result: how to use these
    /// tools (order of calls, rules). Every client receives them.
    pub fn with_instructions(mut self, instructions: impl Into<String>) -> Self {
        self.instructions = Some(instructions.into());
        self
    }

    pub fn instructions(&self) -> Option<&str> {
        self.instructions.as_deref()
    }

    /// Serve a static text resource (`resources/list`, `resources/read`) to
    /// every authenticated principal. Not permission-filtered: no tenant data.
    pub fn add_resource(&mut self, resource: TextResource) -> Result<(), RegistrationError> {
        if resource.uri.trim().is_empty() || resource.name.trim().is_empty() {
            return Err(RegistrationError::InvalidResource(resource.uri));
        }
        if self.resources.contains_key(&resource.uri) {
            return Err(RegistrationError::DuplicateResource(resource.uri));
        }
        self.resources.insert(resource.uri.clone(), resource);
        Ok(())
    }

    /// Serve a skill (MCP Skills extension): its files as `skill://<name>/<path>`
    /// resources, plus `skills/list` and `skills/get`, and the
    /// `io.modelcontextprotocol/skills` capability.
    pub fn add_skill(&mut self, skill: Skill) -> Result<(), RegistrationError> {
        if self.skills.iter().any(|s| s.name() == skill.name()) {
            return Err(RegistrationError::DuplicateResource(skill.uri("SKILL.md")));
        }
        let resources: Vec<TextResource> = skill.resources().collect();
        if let Some(taken) = resources
            .iter()
            .find(|r| self.resources.contains_key(&r.uri))
        {
            return Err(RegistrationError::DuplicateResource(taken.uri.clone()));
        }
        for r in resources {
            self.resources.insert(r.uri.clone(), r);
        }
        self.skills.push(skill);
        Ok(())
    }

    /// Registered resources, skill files included, ordered by URI.
    pub fn resources(&self) -> impl Iterator<Item = &TextResource> {
        self.resources.values()
    }

    pub fn skills(&self) -> &[Skill] {
        &self.skills
    }

    /// Register a typed application function. Input must have an object JSON schema.
    /// Input shape is checked by Serde; business constraints belong in the handler.
    pub fn register<I, O, F, Fut>(
        &mut self,
        capability: Capability,
        handler: F,
    ) -> Result<(), RegistrationError>
    where
        I: DeserializeOwned + JsonSchema + Send + 'static,
        O: Serialize + JsonSchema + Send + 'static,
        F: Fn(Principal, I) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<O, ToolError>> + Send + 'static,
    {
        if self.entries.contains_key(&capability.name) {
            return Err(RegistrationError::Duplicate(capability.name));
        }
        if capability.name.is_empty()
            || capability.version.trim().is_empty()
            || capability.name.len() > 64
            || !capability
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            || capability.description.trim().is_empty()
            || capability.permission.trim().is_empty()
        {
            return Err(RegistrationError::InvalidCapability);
        }
        let schema = rmcp::handler::server::tool::schema_for_input::<I>()
            .map_err(|_| RegistrationError::InvalidInputSchema)?;
        let tool = Tool::new(
            capability.name.clone(),
            capability.description.clone(),
            schema,
        )
        .with_output_schema::<O>()
        .with_annotations(
            ToolAnnotations::new()
                .read_only(capability.effect == Effect::Read)
                .open_world(capability.effect == Effect::External),
        );
        let handler = Arc::new(handler);
        self.entries.insert(
            capability.name.clone(),
            Entry {
                capability,
                tool,
                handler: Box::new(move |principal, arguments| {
                    let handler = handler.clone();
                    Box::pin(async move {
                        let input = serde_json::from_value(arguments).map_err(|_| {
                            ToolError::new(
                                "invalid_input",
                                "Arguments do not match the tool input type",
                            )
                        })?;
                        let output = handler(principal, input).await?;
                        serde_json::to_value(output).map_err(|_| {
                            ToolError::new("invalid_output", "The tool could not encode its result")
                        })
                    })
                }),
            },
        );
        Ok(())
    }

    pub fn tools(&self, principal: &Principal) -> Vec<Tool> {
        self.entries
            .values()
            .filter(|entry| entry.capability.visible_to(principal))
            .map(|entry| entry.tool.clone())
            .collect()
    }

    /// Also usable by an in-app agent. The caller must supply authenticated identity.
    pub async fn invoke(
        &self,
        principal: Principal,
        name: &str,
        arguments: Value,
    ) -> Result<Value, ToolError> {
        // OpenTelemetry GenAI conventions, exported by the host's tracing-opentelemetry layer.
        // Never record arguments, credentials or returned application data.
        let span = tracing::info_span!(
            "agent.tool",
            otel.name = %format_args!("execute_tool {name}"),
            gen_ai.operation.name = "execute_tool",
            gen_ai.tool.name = name,
            agent.effect = tracing::field::Empty,
            tenant_id = %principal.tenant_id,
            client_id = %principal.client_id,
            agent.request_id = tracing::field::Empty,
            error.type = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        );
        let result = self
            .invoke_entry(principal.clone(), name, arguments)
            .instrument(span.clone())
            .await;
        if let Err(error) = &result {
            span.record("error.type", error.code);
            span.record("otel.status_code", "ERROR");
        }
        span.in_scope(|| {
            tracing::info!(tool = name, tenant_id = %principal.tenant_id, client_id = %principal.client_id,
                success = result.is_ok(), "Agent invocation completed");
        });
        result
    }

    async fn invoke_entry(
        &self,
        principal: Principal,
        name: &str,
        arguments: Value,
    ) -> Result<Value, ToolError> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| ToolError::new("unavailable", "Tool is unavailable"))?;
        tracing::Span::current().record(
            "agent.effect",
            tracing::field::debug(entry.capability.effect),
        );
        entry
            .capability
            .authorize(&principal)
            .map_err(|error| match error {
                AccessError::Forbidden => ToolError::new("unavailable", "Tool is unavailable"),
                AccessError::ApprovalRequired => {
                    ToolError::new("approval_required", error.to_string())
                }
            })?;
        (entry.handler)(principal, arguments).await
    }
}

/// Messages are returned to the agent. Supply safe categories, never raw database/provider errors.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct ToolError {
    pub code: &'static str,
    pub message: String,
    /// Durable actions retry only retryable errors; a permanent one fails the action at once.
    pub retryable: bool,
}

impl ToolError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: true,
        }
    }

    /// An error that retrying cannot fix, such as failed business validation.
    pub fn permanent(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            retryable: false,
            ..Self::new(code, message)
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    #[error("Capability is already registered: {0}")]
    Duplicate(String),
    #[error(
        "Capability needs a name (1–64 ASCII letters, digits, underscores or hyphens), description and permission"
    )]
    InvalidCapability,
    #[error("Tool input must have an object JSON schema")]
    InvalidInputSchema,
    #[error("A resource needs a URI and a name: {0}")]
    InvalidResource(String),
    #[error("Resource is already registered: {0}")]
    DuplicateResource(String),
    #[error("Invalid skill: {0}")]
    InvalidSkill(String),
}

#[derive(Clone)]
struct McpServer(Arc<Agent>);

fn principal(context: &RequestContext<RoleServer>) -> Result<Principal, McpError> {
    context
        .extensions
        .get::<axum::http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<Principal>())
        .cloned()
        .ok_or_else(|| McpError::invalid_request("Authentication required", None))
}

impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools();
        let capabilities = match (self.0.resources.is_empty(), self.0.skills.is_empty()) {
            (true, _) => capabilities.build(),
            (false, true) => capabilities.enable_resources().build(),
            (false, false) => capabilities.enable_resources().enable_skills().build(),
        };
        let config = ServerConfig::new(capabilities).with_server_info(Implementation::new(
            "oxidt-agent",
            env!("CARGO_PKG_VERSION"),
        ));
        match &self.0.instructions {
            Some(i) => config.with_instructions(i.clone()),
            None => config,
        }
    }

    async fn list_resources(
        &self,
        _: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        principal(&context)?;
        Ok(ListResourcesResult::with_all_items(
            self.0
                .resources
                .values()
                .map(TextResource::listing)
                .collect(),
        ))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        principal(&context)?;
        let resource = self
            .0
            .resources
            .get(&request.uri)
            .ok_or_else(|| McpError::resource_not_found(request.uri.clone(), None))?;
        Ok(ReadResourceResult::new(vec![
            ResourceContents::text(resource.text.clone(), resource.uri.clone())
                .with_mime_type(resource.mime_type.clone()),
        ])
        .into())
    }

    async fn list_skills(
        &self,
        _: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListSkillsResult, McpError> {
        principal(&context)?;
        Ok(ListSkillsResult::with_all_items(
            self.0.skills.iter().map(Skill::manifest).collect(),
        ))
    }

    async fn get_skill(
        &self,
        request: GetSkillRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetSkillResult, McpError> {
        principal(&context)?;
        self.0
            .skills
            .iter()
            .map(Skill::manifest)
            .find(|s| s.uri == request.uri)
            .map(GetSkillResult::new)
            .ok_or_else(|| McpError::invalid_params(format!("unknown skill {}", request.uri), None))
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult {
            tools: self.0.tools(&principal(&context)?),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let principal = principal(&context)?;
        let result = self
            .0
            .invoke(
                principal,
                &request.name,
                Value::Object(request.arguments.unwrap_or_default()),
            )
            .await;
        Ok(match result {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => CallToolResult::structured_error(
                json!({"code": error.code, "message": error.message}),
            ),
        }
        .into())
    }
}
