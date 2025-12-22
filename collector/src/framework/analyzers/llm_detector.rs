use super::{Analyzer, AnalyzerError};
use crate::framework::runners::EventStream;
use async_trait::async_trait;
use futures::stream::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Global metrics storage for LLM detector
static LLM_DETECTOR_GLOBAL_METRICS: std::sync::OnceLock<Arc<Mutex<DetectorMetrics>>> = std::sync::OnceLock::new();

/// Print global LLM detector metrics
pub fn print_global_llm_detector_metrics() {
    if let Some(metrics_ref) = LLM_DETECTOR_GLOBAL_METRICS.get() {
        if let Ok(metrics) = metrics_ref.lock() {
            println!("[LLMDetector Global Metrics] Total: {}, Detected: {}, Deduplicated: {}, LLM: {}, Streaming: {}, MCP: {}, A2A: {}, Tools: {}, SSL Skipped: {}", 
                     metrics.total_events,
                     metrics.detected_events,
                     metrics.deduplicated_events,
                     metrics.llm_events,
                     metrics.streaming_events,
                     metrics.mcp_events,
                     metrics.a2a_events,
                     metrics.tool_events,
                     metrics.skipped_ssl_duplicates);
        }
    } else {
        println!("[LLMDetector Global Metrics] No metrics available");
    }
}

/// Update global metrics
fn update_global_metrics(metrics: &DetectorMetrics) {
    if let Some(metrics_ref) = LLM_DETECTOR_GLOBAL_METRICS.get() {
        if let Ok(mut global) = metrics_ref.lock() {
            *global = metrics.clone();
        }
    }
}

/// Detection category for the event
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DetectionCategory {
    LlmRequest,
    LlmResponse,
    LlmStreamChunk,  // SSE/streaming delta responses
    McpToolCall,
    McpToolList,
    McpToolResult,
    McpResourceRead,
    McpPromptGet,
    A2AMessage,
    A2ATaskSend,
    A2ATaskGet,
    ToolCall,
    ToolResult,
}

impl std::fmt::Display for DetectionCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DetectionCategory::LlmRequest => write!(f, "llm_request"),
            DetectionCategory::LlmResponse => write!(f, "llm_response"),
            DetectionCategory::LlmStreamChunk => write!(f, "llm_stream_chunk"),
            DetectionCategory::McpToolCall => write!(f, "mcp_tool_call"),
            DetectionCategory::McpToolList => write!(f, "mcp_tool_list"),
            DetectionCategory::McpToolResult => write!(f, "mcp_tool_result"),
            DetectionCategory::McpResourceRead => write!(f, "mcp_resource_read"),
            DetectionCategory::McpPromptGet => write!(f, "mcp_prompt_get"),
            DetectionCategory::A2AMessage => write!(f, "a2a_message"),
            DetectionCategory::A2ATaskSend => write!(f, "a2a_task_send"),
            DetectionCategory::A2ATaskGet => write!(f, "a2a_task_get"),
            DetectionCategory::ToolCall => write!(f, "tool_call"),
            DetectionCategory::ToolResult => write!(f, "tool_result"),
        }
    }
}

/// Metrics for LLM detection
#[derive(Debug, Clone, Default)]
pub struct DetectorMetrics {
    pub total_events: u64,
    pub detected_events: u64,
    pub deduplicated_events: u64,
    pub llm_events: u64,
    pub streaming_events: u64,
    pub mcp_events: u64,
    pub a2a_events: u64,
    pub tool_events: u64,
    pub skipped_ssl_duplicates: u64,
}

/// Deduplication entry with expiry tracking
struct DedupeEntry {
    last_seen: Instant,
    count: u32,
}

/// LLM/MCP/A2A Detector with deduplication
/// 
/// This analyzer detects:
/// - LLM API calls (OpenAI, Anthropic, Cohere, Ollama, Azure, Gemini, Bedrock, etc.)
/// - MCP (Model Context Protocol) tool calls and results
/// - A2A (Agent-to-Agent) protocol messages
/// - Generic tool calls in various formats
/// - Streaming SSE/delta responses
pub struct LLMDetector {
    name: String,
    /// Deduplication cache: hash -> entry
    dedupe_cache: HashMap<u64, DedupeEntry>,
    /// Cache of recently seen http_parser events to avoid ssl duplicates
    /// Key: (pid, body_hash), Value: timestamp
    http_parser_seen: HashMap<(u32, u64), Instant>,
    /// TTL for deduplication entries
    dedupe_ttl: Duration,
    /// Last cleanup time
    last_cleanup: Instant,
    /// Cleanup interval
    cleanup_interval: Duration,
    /// Debug mode
    debug: bool,
    /// Metrics
    metrics: DetectorMetrics,
}

#[allow(dead_code)]
impl LLMDetector {
    /// Create a new LLM detector with default settings
    pub fn new() -> Self {
        // Initialize global metrics if not already done
        let _ = LLM_DETECTOR_GLOBAL_METRICS.set(Arc::new(Mutex::new(DetectorMetrics::default())));
        
        Self {
            name: "LLMDetector".to_string(),
            dedupe_cache: HashMap::new(),
            http_parser_seen: HashMap::new(),
            dedupe_ttl: Duration::from_secs(5),
            last_cleanup: Instant::now(),
            cleanup_interval: Duration::from_secs(10),
            debug: false,
            metrics: DetectorMetrics::default(),
        }
    }

    /// Set deduplication TTL
    pub fn with_dedupe_ttl(mut self, ttl_secs: u64) -> Self {
        self.dedupe_ttl = Duration::from_secs(ttl_secs);
        self
    }

    /// Enable debug mode
    pub fn with_debug(mut self) -> Self {
        self.debug = true;
        self
    }

    /// Detect and categorize the event
    fn detect(&self, data: &Value) -> Option<DetectionResult> {
        let body = data.get("body").and_then(|v| v.as_str()).unwrap_or("");
        let path = data.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let message_type = data.get("message_type").and_then(|v| v.as_str()).unwrap_or("");
        let is_request = message_type == "request";

        // Try to detect category (order matters - more specific first)
        
        // 1. MCP Detection (JSON-RPC with specific methods)
        if let Some(result) = self.detect_mcp(body) {
            return Some(result);
        }

        // 2. A2A Detection (Agent-to-Agent protocol)
        if let Some(result) = self.detect_a2a(body) {
            return Some(result);
        }

        // 3. Tool Calls (OpenAI/Anthropic style)
        if let Some(result) = self.detect_tool_calls(body, is_request) {
            return Some(result);
        }

        // 4. LLM API Detection (generic)
        if let Some(result) = self.detect_llm(body, path, is_request) {
            return Some(result);
        }

        None
    }

    /// Detect MCP (Model Context Protocol) messages
    fn detect_mcp(&self, body: &str) -> Option<DetectionResult> {
        // MCP uses JSON-RPC 2.0
        if !body.contains("\"jsonrpc\"") {
            return None;
        }

        // tools/call - invoking a tool
        if body.contains("\"method\"") && 
           (body.contains("\"tools/call\"") || body.contains("\"method\": \"tools/call\"")) {
            let tool_name = self.extract_json_field(body, "name");
            return Some(DetectionResult {
                category: DetectionCategory::McpToolCall,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name,
                method: Some("tools/call".to_string()),
            });
        }

        // tools/list - listing available tools
        if body.contains("\"tools/list\"") || body.contains("\"method\": \"tools/list\"") {
            return Some(DetectionResult {
                category: DetectionCategory::McpToolList,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name: None,
                method: Some("tools/list".to_string()),
            });
        }

        // Tool result (response with result containing tools)
        if body.contains("\"result\"") && body.contains("\"content\"") {
            return Some(DetectionResult {
                category: DetectionCategory::McpToolResult,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name: None,
                method: None,
            });
        }

        // resources/read
        if body.contains("\"resources/read\"") {
            return Some(DetectionResult {
                category: DetectionCategory::McpResourceRead,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name: None,
                method: Some("resources/read".to_string()),
            });
        }

        // prompts/get
        if body.contains("\"prompts/get\"") {
            return Some(DetectionResult {
                category: DetectionCategory::McpPromptGet,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name: None,
                method: Some("prompts/get".to_string()),
            });
        }

        None
    }

    /// Detect A2A (Agent-to-Agent) protocol messages
    fn detect_a2a(&self, body: &str) -> Option<DetectionResult> {
        // A2A also uses JSON-RPC but with specific method patterns
        if !body.contains("\"jsonrpc\"") {
            return None;
        }

        // Task-related methods
        if body.contains("\"tasks/send\"") || body.contains("\"method\": \"tasks/send\"") {
            return Some(DetectionResult {
                category: DetectionCategory::A2ATaskSend,
                provider: Some("a2a".to_string()),
                model: None,
                tool_name: None,
                method: Some("tasks/send".to_string()),
            });
        }

        if body.contains("\"tasks/get\"") || body.contains("\"method\": \"tasks/get\"") {
            return Some(DetectionResult {
                category: DetectionCategory::A2ATaskGet,
                provider: Some("a2a".to_string()),
                model: None,
                tool_name: None,
                method: Some("tasks/get".to_string()),
            });
        }

        // Generic agent/task patterns
        if (body.contains("\"agent\"") || body.contains("\"task\"")) && 
           body.contains("\"method\"") {
            let method = self.extract_json_field(body, "method");
            return Some(DetectionResult {
                category: DetectionCategory::A2AMessage,
                provider: Some("a2a".to_string()),
                model: None,
                tool_name: None,
                method,
            });
        }

        None
    }

    /// Detect tool calls (OpenAI/Anthropic style)
    fn detect_tool_calls(&self, body: &str, _is_request: bool) -> Option<DetectionResult> {
        // OpenAI function calling / tool_calls
        if body.contains("\"tool_calls\"") || body.contains("\"function_call\"") {
            let tool_name = self.extract_tool_name(body);
            return Some(DetectionResult {
                category: DetectionCategory::ToolCall,
                provider: self.detect_provider_from_body(body),
                model: self.extract_json_field(body, "model"),
                tool_name,
                method: None,
            });
        }

        // Anthropic tool_use
        if body.contains("\"tool_use\"") || body.contains("\"type\":\"tool_use\"") {
            let tool_name = self.extract_json_field(body, "name");
            return Some(DetectionResult {
                category: DetectionCategory::ToolCall,
                provider: Some("anthropic".to_string()),
                model: self.extract_json_field(body, "model"),
                tool_name,
                method: None,
            });
        }

        // Tool results
        if body.contains("\"tool_call_id\"") || body.contains("\"tool_result\"") {
            let tool_name = self.extract_json_field(body, "name");
            return Some(DetectionResult {
                category: DetectionCategory::ToolResult,
                provider: self.detect_provider_from_body(body),
                model: None,
                tool_name,
                method: None,
            });
        }

        // Anthropic tool_result
        if body.contains("\"type\":\"tool_result\"") {
            return Some(DetectionResult {
                category: DetectionCategory::ToolResult,
                provider: Some("anthropic".to_string()),
                model: None,
                tool_name: None,
                method: None,
            });
        }

        None
    }

    /// Detect LLM API calls
    fn detect_llm(&self, body: &str, path: &str, is_request: bool) -> Option<DetectionResult> {
        // Path-based detection (fast check)
        let llm_paths = [
            "/v1/chat/completions",
            "/v1/messages",
            "/v1/complete",
            "/v1/completions",
            "/api/generate",
            "/v1/engines",
            "/chat/completions",
            "/api/chat",
        ];
        
        let path_match = llm_paths.iter().any(|p| path.contains(p));

        // Body content detection
        let llm_body_patterns = [
            ("\"messages\"", 1),
            ("\"role\":\"user\"", 2),
            ("\"role\": \"user\"", 2),
            ("\"role\":\"assistant\"", 2),
            ("\"role\": \"assistant\"", 2),
            ("\"role\":\"system\"", 2),
            ("\"role\": \"system\"", 2),
            ("\"prompt\"", 1),
            ("\"choices\"", 2),
            ("\"delta\"", 1),
            ("\"content_block\"", 2),
            ("\"finish_reason\"", 1),
            ("\"completion\"", 1),
        ];

        let body_score: i32 = llm_body_patterns
            .iter()
            .filter(|(pattern, _)| body.contains(pattern))
            .map(|(_, score)| score)
            .sum();

        // Need path match OR high body score
        if !path_match && body_score < 3 {
            return None;
        }

        let category = if is_request {
            DetectionCategory::LlmRequest
        } else {
            DetectionCategory::LlmResponse
        };

        let provider = self.detect_provider(path, body);
        let model = self.extract_json_field(body, "model");

        Some(DetectionResult {
            category,
            provider,
            model,
            tool_name: None,
            method: None,
        })
    }

    /// Detect the LLM provider from path and body
    fn detect_provider(&self, path: &str, body: &str) -> Option<String> {
        // Path-based
        if path.contains("openai") {
            return Some("openai".to_string());
        }
        if path.contains("anthropic") {
            return Some("anthropic".to_string());
        }
        if path.contains("cohere") {
            return Some("cohere".to_string());
        }
        if path.contains("/api/generate") || path.contains("/api/chat") {
            return Some("ollama".to_string());
        }

        // Body-based
        self.detect_provider_from_body(body)
    }

    /// Detect provider from body content only
    fn detect_provider_from_body(&self, body: &str) -> Option<String> {
        if body.contains("gpt-4") || body.contains("gpt-3.5") || body.contains("\"choices\"") {
            return Some("openai".to_string());
        }
        if body.contains("claude") || body.contains("content_block") {
            return Some("anthropic".to_string());
        }
        if body.contains("command") && body.contains("cohere") {
            return Some("cohere".to_string());
        }
        None
    }

    /// Extract tool name from various formats
    fn extract_tool_name(&self, body: &str) -> Option<String> {
        // Try function.name pattern (OpenAI)
        if let Some(start) = body.find("\"function\"") {
            let sub = &body[start..];
            if let Some(name) = self.extract_json_field(sub, "name") {
                return Some(name);
            }
        }
        
        // Try direct name field
        self.extract_json_field(body, "name")
    }

    /// Simple JSON field extraction without full parsing
    fn extract_json_field(&self, text: &str, field: &str) -> Option<String> {
        let patterns = [
            format!("\"{}\":\"", field),
            format!("\"{}\": \"", field),
        ];
        
        for pattern in &patterns {
            if let Some(start) = text.find(pattern) {
                let value_start = start + pattern.len();
                if let Some(end) = text[value_start..].find('"') {
                    let value = &text[value_start..value_start + end];
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
        None
    }

    /// Compute hash for deduplication
    fn compute_hash(&self, pid: u32, comm: &str, data: &Value) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        let mut hasher = DefaultHasher::new();
        
        // Hash key components
        pid.hash(&mut hasher);
        comm.hash(&mut hasher);
        
        // Hash relevant body content (normalized)
        if let Some(body) = data.get("body").and_then(|v| v.as_str()) {
            let normalized = self.normalize_for_hash(body);
            normalized.hash(&mut hasher);
        }
        
        // Hash path if present
        if let Some(path) = data.get("path").and_then(|v| v.as_str()) {
            path.hash(&mut hasher);
        }

        // Hash method if present
        if let Some(method) = data.get("method").and_then(|v| v.as_str()) {
            method.hash(&mut hasher);
        }
        
        hasher.finish()
    }

    /// Normalize content for hashing (remove timestamps, IDs, etc.)
    fn normalize_for_hash(&self, content: &str) -> String {
        let mut result = content.to_string();
        
        // Remove timestamp patterns (ISO 8601)
        // Simple approach without regex for efficiency
        // Format: 2024-12-22T10:30:00
        let mut chars: Vec<char> = result.chars().collect();
        let mut i = 0;
        while i + 19 < chars.len() {
            if chars[i].is_ascii_digit() && chars[i+4] == '-' && chars[i+7] == '-' 
               && chars[i+10] == 'T' && chars[i+13] == ':' && chars[i+16] == ':' {
                for j in i..i+19 {
                    if j < chars.len() {
                        chars[j] = 'X';
                    }
                }
            }
            i += 1;
        }
        result = chars.into_iter().collect();
        
        result
    }

    /// Check if event is duplicate (returns true if duplicate)
    fn is_duplicate(&mut self, hash: u64) -> bool {
        let now = Instant::now();
        
        // Periodic cleanup
        if now.duration_since(self.last_cleanup) > self.cleanup_interval {
            self.cleanup_expired();
            self.last_cleanup = now;
        }

        if let Some(entry) = self.dedupe_cache.get_mut(&hash) {
            if now.duration_since(entry.last_seen) < self.dedupe_ttl {
                entry.count += 1;
                entry.last_seen = now;
                return true;
            }
        }

        // New entry
        self.dedupe_cache.insert(hash, DedupeEntry {
            last_seen: now,
            count: 1,
        });
        
        false
    }

    /// Remove expired entries from dedupe cache
    fn cleanup_expired(&mut self) {
        let now = Instant::now();
        self.dedupe_cache.retain(|_, entry| {
            now.duration_since(entry.last_seen) < self.dedupe_ttl
        });
    }

    /// Update metrics based on detection category
    fn update_metrics(&mut self, category: &DetectionCategory) {
        self.metrics.detected_events += 1;
        
        match category {
            DetectionCategory::LlmRequest | DetectionCategory::LlmResponse => {
                self.metrics.llm_events += 1;
            }
            DetectionCategory::LlmStreamChunk => {
                self.metrics.llm_events += 1;
                self.metrics.streaming_events += 1;
            }
            DetectionCategory::McpToolCall | DetectionCategory::McpToolList | 
            DetectionCategory::McpToolResult | DetectionCategory::McpResourceRead |
            DetectionCategory::McpPromptGet => {
                self.metrics.mcp_events += 1;
            }
            DetectionCategory::A2AMessage | DetectionCategory::A2ATaskSend | 
            DetectionCategory::A2ATaskGet => {
                self.metrics.a2a_events += 1;
            }
            DetectionCategory::ToolCall | DetectionCategory::ToolResult => {
                self.metrics.tool_events += 1;
            }
        }
        
        update_global_metrics(&self.metrics);
    }

    // ==================== Raw SSL extraction methods ====================

    /// Extract LLM-relevant content from raw SSL data (including HTTP/2)
    /// Returns (body, path, message_type) if LLM content is found
    fn extract_from_raw_ssl(raw_data: &str) -> Option<(String, String, String)> {
        // Try to determine the path from the raw data first
        let path = Self::extract_path_from_raw(raw_data);
        
        // Look for JSON objects that contain LLM patterns
        // Try to find the start of a valid JSON object with LLM content
        let json_starts = [
            "{\"model\"",
            "{ \"model\"",
            "{\"messages\"",
            "{ \"messages\"",
            "{\"choices\"",
            "{ \"choices\"",
            "{\"prompt\"",
            "{ \"prompt\"",
            "{\n",  // Pretty-printed JSON
        ];
        
        let mut best_json: Option<String> = None;
        
        for start_pattern in &json_starts {
            if let Some(start_idx) = raw_data.find(start_pattern) {
                let remaining = &raw_data[start_idx..];
                // Find the matching closing brace by counting
                if let Some(json_str) = Self::extract_balanced_json(remaining) {
                    // Verify it has LLM patterns
                    let has_llm = json_str.contains("\"messages\"") ||
                                  json_str.contains("\"model\"") ||
                                  json_str.contains("\"choices\"") ||
                                  json_str.contains("\"completion\"") ||
                                  json_str.contains("\"prompt\"");
                    if has_llm {
                        best_json = Some(json_str);
                        break;
                    }
                }
            }
        }
        
        let potential_json = best_json?;
        
        // Determine if request or response based on content
        let msg_type = if potential_json.contains("\"choices\"") || 
                         potential_json.contains("\"completion\"") ||
                         potential_json.contains("\"finish_reason\"") ||
                         potential_json.contains("\"usage\"") {
            "response"
        } else if potential_json.contains("\"messages\"") && 
                  (potential_json.contains("\"role\"") || potential_json.contains("\"model\"")) {
            "request"
        } else {
            "unknown"
        };
        
        Some((potential_json, path, msg_type.to_string()))
    }
    
    /// Extract a balanced JSON object from the start of the string
    fn extract_balanced_json(s: &str) -> Option<String> {
        if !s.starts_with('{') && !s.starts_with("{\n") && !s.starts_with("{ ") {
            // Find the actual start
            let start = s.find('{')?;
            return Self::extract_balanced_json(&s[start..]);
        }
        
        let mut depth = 0;
        let mut in_string = false;
        let mut escape_next = false;
        
        for (i, c) in s.char_indices() {
            if escape_next {
                escape_next = false;
                continue;
            }
            
            match c {
                '\\' if in_string => escape_next = true,
                '"' => in_string = !in_string,
                '{' if !in_string => depth += 1,
                '}' if !in_string => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(s[..=i].to_string());
                    }
                }
                _ => {}
            }
        }
        
        None
    }
    
    /// Try to extract path from raw HTTP data
    fn extract_path_from_raw(raw_data: &str) -> String {
        // Look for common LLM API paths in the raw data (expanded list)
        let llm_paths = [
            // OpenAI
            "/v1/chat/completions",
            "/v1/completions",
            "/v1/engines",
            "/chat/completions",
            // Azure OpenAI
            "/openai/deployments/",
            // Anthropic
            "/v1/messages", 
            "/v1/complete",
            // Google Gemini / Vertex AI
            "/v1beta/models/",
            "/v1/models/",
            "generateContent",
            "streamGenerateContent",
            // AWS Bedrock
            "/model/",
            "invoke-with-response-stream",
            // Ollama
            "/api/generate",
            "/api/chat",
            // Groq / Together / Fireworks
            "/inference/",
            // Mistral
            "/v1/fim/completions",
            // Replicate
            "/v1/predictions",
        ];
        
        for path in &llm_paths {
            if raw_data.contains(path) {
                return path.to_string();
            }
        }
        
        // Try to extract from HTTP/1.1 request line
        if let Some(post_idx) = raw_data.find("POST ") {
            let after_post = &raw_data[post_idx + 5..];
            if let Some(space_idx) = after_post.find(' ') {
                let path = &after_post[..space_idx];
                if path.starts_with('/') {
                    return path.to_string();
                }
            }
        }
        
        String::new()
    }

    // ==================== Static methods for use in async closures ====================

    /// Static version of detect for use in async closures
    fn detect_static(data: &Value) -> Option<DetectionResult> {
        let body = data.get("body").and_then(|v| v.as_str()).unwrap_or("");
        let path = data.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let message_type = data.get("message_type").and_then(|v| v.as_str()).unwrap_or("");
        let is_request = message_type == "request";

        // Try to detect category (order matters - more specific first)
        
        // 1. MCP Detection (JSON-RPC with specific methods)
        if let Some(result) = Self::detect_mcp_static(body) {
            return Some(result);
        }

        // 2. A2A Detection (Agent-to-Agent protocol)
        if let Some(result) = Self::detect_a2a_static(body) {
            return Some(result);
        }

        // 3. Tool Calls (OpenAI/Anthropic style)
        if let Some(result) = Self::detect_tool_calls_static(body) {
            return Some(result);
        }

        // 4. LLM API Detection (generic)
        if let Some(result) = Self::detect_llm_static(body, path, is_request) {
            return Some(result);
        }

        None
    }

    /// Static MCP detection
    fn detect_mcp_static(body: &str) -> Option<DetectionResult> {
        if !body.contains("\"jsonrpc\"") {
            return None;
        }

        if body.contains("\"method\"") && 
           (body.contains("\"tools/call\"") || body.contains("\"method\": \"tools/call\"")) {
            let tool_name = Self::extract_json_field_static(body, "name");
            return Some(DetectionResult {
                category: DetectionCategory::McpToolCall,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name,
                method: Some("tools/call".to_string()),
            });
        }

        if body.contains("\"tools/list\"") || body.contains("\"method\": \"tools/list\"") {
            return Some(DetectionResult {
                category: DetectionCategory::McpToolList,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name: None,
                method: Some("tools/list".to_string()),
            });
        }

        if body.contains("\"result\"") && body.contains("\"content\"") {
            return Some(DetectionResult {
                category: DetectionCategory::McpToolResult,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name: None,
                method: None,
            });
        }

        if body.contains("\"resources/read\"") {
            return Some(DetectionResult {
                category: DetectionCategory::McpResourceRead,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name: None,
                method: Some("resources/read".to_string()),
            });
        }

        if body.contains("\"prompts/get\"") {
            return Some(DetectionResult {
                category: DetectionCategory::McpPromptGet,
                provider: Some("mcp".to_string()),
                model: None,
                tool_name: None,
                method: Some("prompts/get".to_string()),
            });
        }

        None
    }

    /// Static A2A detection
    fn detect_a2a_static(body: &str) -> Option<DetectionResult> {
        if !body.contains("\"jsonrpc\"") {
            return None;
        }

        if body.contains("\"tasks/send\"") || body.contains("\"method\": \"tasks/send\"") {
            return Some(DetectionResult {
                category: DetectionCategory::A2ATaskSend,
                provider: Some("a2a".to_string()),
                model: None,
                tool_name: None,
                method: Some("tasks/send".to_string()),
            });
        }

        if body.contains("\"tasks/get\"") || body.contains("\"method\": \"tasks/get\"") {
            return Some(DetectionResult {
                category: DetectionCategory::A2ATaskGet,
                provider: Some("a2a".to_string()),
                model: None,
                tool_name: None,
                method: Some("tasks/get".to_string()),
            });
        }

        if (body.contains("\"agent\"") || body.contains("\"task\"")) && 
           body.contains("\"method\"") {
            let method = Self::extract_json_field_static(body, "method");
            return Some(DetectionResult {
                category: DetectionCategory::A2AMessage,
                provider: Some("a2a".to_string()),
                model: None,
                tool_name: None,
                method,
            });
        }

        None
    }

    /// Static tool calls detection
    fn detect_tool_calls_static(body: &str) -> Option<DetectionResult> {
        if body.contains("\"tool_calls\"") || body.contains("\"function_call\"") {
            let tool_name = Self::extract_tool_name_static(body);
            return Some(DetectionResult {
                category: DetectionCategory::ToolCall,
                provider: Self::detect_provider_from_body_static(body),
                model: Self::extract_json_field_static(body, "model"),
                tool_name,
                method: None,
            });
        }

        if body.contains("\"tool_use\"") || body.contains("\"type\":\"tool_use\"") {
            let tool_name = Self::extract_json_field_static(body, "name");
            return Some(DetectionResult {
                category: DetectionCategory::ToolCall,
                provider: Some("anthropic".to_string()),
                model: Self::extract_json_field_static(body, "model"),
                tool_name,
                method: None,
            });
        }

        if body.contains("\"tool_call_id\"") || body.contains("\"tool_result\"") {
            let tool_name = Self::extract_json_field_static(body, "name");
            return Some(DetectionResult {
                category: DetectionCategory::ToolResult,
                provider: Self::detect_provider_from_body_static(body),
                model: None,
                tool_name,
                method: None,
            });
        }

        if body.contains("\"type\":\"tool_result\"") {
            return Some(DetectionResult {
                category: DetectionCategory::ToolResult,
                provider: Some("anthropic".to_string()),
                model: None,
                tool_name: None,
                method: None,
            });
        }

        None
    }

    /// Static LLM detection
    fn detect_llm_static(body: &str, path: &str, is_request: bool) -> Option<DetectionResult> {
        // Expanded path patterns for more providers
        let llm_paths = [
            // OpenAI
            "/v1/chat/completions",
            "/v1/completions",
            "/v1/engines",
            "/chat/completions",
            // Azure OpenAI
            "/openai/deployments/",
            // Anthropic
            "/v1/messages",
            "/v1/complete",
            // Google Gemini / Vertex AI
            "/v1beta/models/",
            "/v1/models/",
            "generateContent",
            "streamGenerateContent",
            // AWS Bedrock
            "/model/",
            "invoke-with-response-stream",
            // Ollama
            "/api/generate",
            "/api/chat",
            // Groq / Together / Fireworks (OpenAI-compatible)
            "/inference/",
            // Mistral
            "/v1/fim/completions",
            // Replicate
            "/v1/predictions",
        ];
        
        let path_match = llm_paths.iter().any(|p| path.contains(p));

        // Streaming detection patterns
        let is_streaming = body.contains("\"delta\"") || 
                          body.contains("\"event\":\"") ||
                          body.contains("data: {") ||
                          body.contains("\"type\":\"content_block_delta\"");

        let llm_body_patterns = [
            ("\"messages\"", 1),
            ("\"role\":\"user\"", 2),
            ("\"role\": \"user\"", 2),
            ("\"role\":\"assistant\"", 2),
            ("\"role\": \"assistant\"", 2),
            ("\"role\":\"system\"", 2),
            ("\"role\": \"system\"", 2),
            ("\"prompt\"", 1),
            ("\"choices\"", 2),
            ("\"delta\"", 1),
            ("\"content_block\"", 2),
            ("\"finish_reason\"", 1),
            ("\"completion\"", 1),
            // Additional patterns for other providers
            ("\"candidates\"", 2),  // Google Gemini
            ("\"generation\"", 1),  // Bedrock
            ("\"response\"", 1),    // Ollama
        ];

        let body_score: i32 = llm_body_patterns
            .iter()
            .filter(|(pattern, _)| body.contains(pattern))
            .map(|(_, score)| score)
            .sum();

        if !path_match && body_score < 3 {
            return None;
        }

        // Determine category: request, response, or streaming chunk
        let category = if is_request {
            DetectionCategory::LlmRequest
        } else if is_streaming && !body.contains("\"finish_reason\"") {
            DetectionCategory::LlmStreamChunk
        } else {
            DetectionCategory::LlmResponse
        };

        let provider = Self::detect_provider_static(path, body);
        let model = Self::extract_json_field_static(body, "model");

        Some(DetectionResult {
            category,
            provider,
            model,
            tool_name: None,
            method: None,
        })
    }

    /// Static provider detection
    fn detect_provider_static(path: &str, body: &str) -> Option<String> {
        // Path-based detection (more providers)
        if path.contains("openai.azure.com") || path.contains("/openai/deployments/") {
            return Some("azure_openai".to_string());
        }
        if path.contains("openai") || path.contains("api.openai.com") {
            return Some("openai".to_string());
        }
        if path.contains("anthropic") || path.contains("api.anthropic.com") {
            return Some("anthropic".to_string());
        }
        if path.contains("cohere") {
            return Some("cohere".to_string());
        }
        if path.contains("generativelanguage.googleapis.com") || path.contains("aiplatform.googleapis.com") {
            return Some("google".to_string());
        }
        if path.contains("bedrock") || path.contains("bedrock-runtime") {
            return Some("aws_bedrock".to_string());
        }
        if path.contains("groq.com") || path.contains("api.groq.com") {
            return Some("groq".to_string());
        }
        if path.contains("together.xyz") || path.contains("api.together.xyz") {
            return Some("together".to_string());
        }
        if path.contains("fireworks.ai") {
            return Some("fireworks".to_string());
        }
        if path.contains("mistral.ai") || path.contains("api.mistral.ai") {
            return Some("mistral".to_string());
        }
        if path.contains("perplexity.ai") {
            return Some("perplexity".to_string());
        }
        if path.contains("replicate.com") {
            return Some("replicate".to_string());
        }
        if path.contains("/api/generate") || path.contains("/api/chat") {
            return Some("ollama".to_string());
        }
        
        Self::detect_provider_from_body_static(body)
    }

    /// Static provider detection from body
    fn detect_provider_from_body_static(body: &str) -> Option<String> {
        // OpenAI model patterns
        if body.contains("gpt-4") || body.contains("gpt-3.5") || body.contains("o1-") || body.contains("chatgpt-") {
            return Some("openai".to_string());
        }
        // Anthropic patterns
        if body.contains("claude-") || body.contains("content_block") {
            return Some("anthropic".to_string());
        }
        // Google Gemini patterns
        if body.contains("gemini-") || body.contains("\"candidates\"") {
            return Some("google".to_string());
        }
        // AWS Bedrock patterns
        if body.contains("amazon.") || body.contains("anthropic.claude") || body.contains("ai21.") {
            return Some("aws_bedrock".to_string());
        }
        // Mistral patterns
        if body.contains("mistral-") || body.contains("mixtral-") {
            return Some("mistral".to_string());
        }
        // Llama patterns (could be various providers)
        if body.contains("llama-") || body.contains("llama3") {
            return Some("llama".to_string());
        }
        // Cohere patterns
        if body.contains("command") && body.contains("cohere") {
            return Some("cohere".to_string());
        }
        // Generic choices pattern (likely OpenAI-compatible)
        if body.contains("\"choices\"") {
            return Some("openai_compatible".to_string());
        }
        None
    }

    /// Static tool name extraction
    fn extract_tool_name_static(body: &str) -> Option<String> {
        if let Some(start) = body.find("\"function\"") {
            let sub = &body[start..];
            if let Some(name) = Self::extract_json_field_static(sub, "name") {
                return Some(name);
            }
        }
        Self::extract_json_field_static(body, "name")
    }

    /// Static JSON field extraction
    fn extract_json_field_static(text: &str, field: &str) -> Option<String> {
        let patterns = [
            format!("\"{}\":\"", field),
            format!("\"{}\": \"", field),
        ];
        
        for pattern in &patterns {
            if let Some(start) = text.find(pattern) {
                let value_start = start + pattern.len();
                if let Some(end) = text[value_start..].find('"') {
                    let value = &text[value_start..value_start + end];
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
        None
    }

    /// Static hash computation
    fn compute_hash_static(pid: u32, comm: &str, data: &Value) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        let mut hasher = DefaultHasher::new();
        
        pid.hash(&mut hasher);
        comm.hash(&mut hasher);
        
        if let Some(body) = data.get("body").and_then(|v| v.as_str()) {
            let normalized = Self::normalize_for_hash_static(body);
            normalized.hash(&mut hasher);
        }
        
        if let Some(path) = data.get("path").and_then(|v| v.as_str()) {
            path.hash(&mut hasher);
        }

        if let Some(method) = data.get("method").and_then(|v| v.as_str()) {
            method.hash(&mut hasher);
        }
        
        hasher.finish()
    }

    /// Static normalization for hashing
    fn normalize_for_hash_static(content: &str) -> String {
        let mut result = content.to_string();
        
        let mut chars: Vec<char> = result.chars().collect();
        let mut i = 0;
        while i + 19 < chars.len() {
            if chars[i].is_ascii_digit() && chars[i+4] == '-' && chars[i+7] == '-' 
               && chars[i+10] == 'T' && chars[i+13] == ':' && chars[i+16] == ':' {
                for j in i..i+19 {
                    if j < chars.len() {
                        chars[j] = 'X';
                    }
                }
            }
            i += 1;
        }
        result = chars.into_iter().collect();
        
        result
    }

    /// Compute a hash of just the body content (for cross-source deduplication)
    fn compute_body_hash(body: &str) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        
        let mut hasher = DefaultHasher::new();
        // Normalize and hash the body
        let normalized = Self::normalize_for_hash_static(body);
        normalized.hash(&mut hasher);
        hasher.finish()
    }
}

/// Result of detection
#[derive(Debug, Clone)]
struct DetectionResult {
    category: DetectionCategory,
    provider: Option<String>,
    model: Option<String>,
    tool_name: Option<String>,
    method: Option<String>,
}

impl Default for LLMDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Analyzer for LLMDetector {
    async fn process(&mut self, stream: EventStream) -> Result<EventStream, AnalyzerError> {
        let dedupe_ttl = self.dedupe_ttl;
        let debug = self.debug;
        
        // We need interior mutability for the mutable state
        let dedupe_cache = Arc::new(Mutex::new(std::mem::take(&mut self.dedupe_cache)));
        let http_parser_seen = Arc::new(Mutex::new(std::mem::take(&mut self.http_parser_seen)));
        let last_cleanup = Arc::new(Mutex::new(self.last_cleanup));
        let cleanup_interval = self.cleanup_interval;
        let metrics = Arc::new(Mutex::new(std::mem::take(&mut self.metrics)));
        
        let filtered_stream = stream.filter_map(move |event| {
            let dedupe_cache = Arc::clone(&dedupe_cache);
            let http_parser_seen = Arc::clone(&http_parser_seen);
            let last_cleanup = Arc::clone(&last_cleanup);
            let metrics = Arc::clone(&metrics);
            
            async move {
                // Process both http_parser and ssl events
                let (body, path, msg_type, from_raw_ssl) = if event.source == "http_parser" {
                    // Standard HTTP parsed event
                    let body = event.data.get("body").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let path = event.data.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let msg_type = event.data.get("message_type").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    
                    // Track this http_parser event to avoid ssl duplicates
                    if !body.is_empty() {
                        let body_hash = LLMDetector::compute_body_hash(&body);
                        if let Ok(mut seen) = http_parser_seen.lock() {
                            seen.insert((event.pid, body_hash), Instant::now());
                        }
                    }
                    
                    (body, path, msg_type, false)
                } else if event.source == "ssl" {
                    // Raw SSL event - try to extract LLM content from raw data
                    let raw_data = event.data.get("data").and_then(|v| v.as_str()).unwrap_or("");
                    
                    // Try to extract body and path from raw SSL data
                    match LLMDetector::extract_from_raw_ssl(raw_data) {
                        Some((body, path, msg_type)) => {
                            // Check if we already saw this content via http_parser
                            let body_hash = LLMDetector::compute_body_hash(&body);
                            let already_seen = {
                                if let Ok(seen) = http_parser_seen.lock() {
                                    if let Some(ts) = seen.get(&(event.pid, body_hash)) {
                                        Instant::now().duration_since(*ts) < dedupe_ttl
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            };
                            
                            if already_seen {
                                if debug {
                                    eprintln!("[LLMDetector] Skipping SSL event - already seen via http_parser from {}", event.comm);
                                }
                                // Update metric for skipped SSL duplicates
                                if let Ok(mut m) = metrics.lock() {
                                    m.skipped_ssl_duplicates += 1;
                                }
                                return None;
                            }
                            
                            (body, path, msg_type, true)
                        },
                        None => {
                            if debug {
                                eprintln!("[LLMDetector] SSL event has no extractable LLM content from {}", event.comm);
                            }
                            return None;
                        }
                    }
                } else {
                    if debug {
                        eprintln!("[LLMDetector] Skipping event with unknown source: {}", event.source);
                    }
                    return None;
                };

                // Update total count
                {
                    let mut m = metrics.lock().ok()?;
                    m.total_events += 1;
                }

                // Debug: print event details before detection
                if debug {
                    eprintln!("[LLMDetector] Processing event: comm={}, path={}, msg_type={}, body_len={}, from_ssl={}", 
                             event.comm, path, msg_type, body.len(), from_raw_ssl);
                }

                // Build detection data (use extracted values for raw SSL)
                let detection_data = if from_raw_ssl {
                    serde_json::json!({
                        "body": body,
                        "path": path,
                        "message_type": msg_type,
                    })
                } else {
                    event.data.clone()
                };

                // Try to detect LLM/MCP/A2A content using static methods
                let detection = match LLMDetector::detect_static(&detection_data) {
                    Some(d) => d,
                    None => {
                        if debug {
                            eprintln!("[LLMDetector] No detection match for event from {}", event.comm);
                        }
                        return None;
                    }
                };

                // Compute hash for deduplication
                let hash = LLMDetector::compute_hash_static(event.pid, &event.comm, &detection_data);

                // Check for duplicates
                let is_dup = {
                    let now = Instant::now();
                    let mut cache = dedupe_cache.lock().ok()?;
                    let mut last_clean = last_cleanup.lock().ok()?;
                    
                    // Periodic cleanup (also clean http_parser_seen)
                    if now.duration_since(*last_clean) > cleanup_interval {
                        cache.retain(|_, entry| {
                            now.duration_since(entry.last_seen) < dedupe_ttl
                        });
                        if let Ok(mut seen) = http_parser_seen.lock() {
                            seen.retain(|_, ts| now.duration_since(*ts) < dedupe_ttl);
                        }
                        *last_clean = now;
                    }

                    if let Some(entry) = cache.get_mut(&hash) {
                        if now.duration_since(entry.last_seen) < dedupe_ttl {
                            entry.count += 1;
                            entry.last_seen = now;
                            true
                        } else {
                            cache.insert(hash, DedupeEntry { last_seen: now, count: 1 });
                            false
                        }
                    } else {
                        cache.insert(hash, DedupeEntry { last_seen: now, count: 1 });
                        false
                    }
                };

                if is_dup {
                    if debug {
                        eprintln!("[LLMDetector] Duplicate: {:?} from {} (hash: {})", 
                                 detection.category, event.comm, hash);
                    }
                    let mut m = metrics.lock().ok()?;
                    m.deduplicated_events += 1;
                    update_global_metrics(&m);
                    return None;
                }

                // Update metrics
                {
                    let mut m = metrics.lock().ok()?;
                    m.detected_events += 1;
                    match &detection.category {
                        DetectionCategory::LlmRequest | DetectionCategory::LlmResponse => {
                            m.llm_events += 1;
                        }
                        DetectionCategory::LlmStreamChunk => {
                            m.llm_events += 1;
                            m.streaming_events += 1;
                        }
                        DetectionCategory::McpToolCall | DetectionCategory::McpToolList | 
                        DetectionCategory::McpToolResult | DetectionCategory::McpResourceRead |
                        DetectionCategory::McpPromptGet => {
                            m.mcp_events += 1;
                        }
                        DetectionCategory::A2AMessage | DetectionCategory::A2ATaskSend | 
                        DetectionCategory::A2ATaskGet => {
                            m.a2a_events += 1;
                        }
                        DetectionCategory::ToolCall | DetectionCategory::ToolResult => {
                            m.tool_events += 1;
                        }
                    }
                    update_global_metrics(&m);
                }

                if debug {
                    eprintln!("[LLMDetector] Detected {:?} from {} (provider: {:?}, tool: {:?})",
                             detection.category, event.comm, detection.provider, detection.tool_name);
                }

                // Create enriched event with detection metadata
                let mut enriched_data = event.data.clone();
                if let Some(obj) = enriched_data.as_object_mut() {
                    obj.insert("_detection".to_string(), serde_json::json!({
                        "category": detection.category.to_string(),
                        "provider": detection.provider,
                        "model": detection.model,
                        "tool_name": detection.tool_name,
                        "method": detection.method,
                        "content_hash": hash,
                        "from_raw_ssl": from_raw_ssl,
                    }));
                    // Add extracted content for raw SSL events
                    if from_raw_ssl {
                        obj.insert("_extracted_body".to_string(), serde_json::Value::String(body));
                        obj.insert("_extracted_path".to_string(), serde_json::Value::String(path));
                        obj.insert("_extracted_msg_type".to_string(), serde_json::Value::String(msg_type));
                    }
                }

                Some(crate::framework::core::Event::new_with_timestamp(
                    event.timestamp,
                    "llm_detector".to_string(),
                    event.pid,
                    event.comm,
                    enriched_data,
                ))
            }
        });

        Ok(Box::pin(filtered_stream))
    }

    fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_detect_openai_request() {
        let detector = LLMDetector::new();
        let data = json!({
            "message_type": "request",
            "path": "/v1/chat/completions",
            "body": r#"{"model":"gpt-4","messages":[{"role":"user","content":"Hello"}]}"#
        });
        
        let result = detector.detect(&data);
        assert!(result.is_some());
        let r = result.unwrap();
        assert!(matches!(r.category, DetectionCategory::LlmRequest));
        assert_eq!(r.provider, Some("openai".to_string()));
        assert_eq!(r.model, Some("gpt-4".to_string()));
    }

    #[test]
    fn test_detect_mcp_tool_call() {
        let detector = LLMDetector::new();
        let data = json!({
            "message_type": "request",
            "path": "/mcp",
            "body": r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_file"}}"#
        });
        
        let result = detector.detect(&data);
        assert!(result.is_some());
        let r = result.unwrap();
        assert!(matches!(r.category, DetectionCategory::McpToolCall));
        assert_eq!(r.provider, Some("mcp".to_string()));
        assert_eq!(r.tool_name, Some("read_file".to_string()));
    }

    #[test]
    fn test_detect_tool_calls() {
        let detector = LLMDetector::new();
        let data = json!({
            "message_type": "response",
            "path": "/v1/chat/completions",
            "body": r#"{"choices":[{"message":{"tool_calls":[{"function":{"name":"get_weather"}}]}}]}"#
        });
        
        let result = detector.detect(&data);
        assert!(result.is_some());
        let r = result.unwrap();
        assert!(matches!(r.category, DetectionCategory::ToolCall));
        assert_eq!(r.tool_name, Some("get_weather".to_string()));
    }

    #[test]
    fn test_deduplication() {
        let mut detector = LLMDetector::new();
        let hash: u64 = 12345;
        
        // First time should not be duplicate
        assert!(!detector.is_duplicate(hash));
        
        // Second time should be duplicate
        assert!(detector.is_duplicate(hash));
    }

    #[test]
    fn test_hash_stability() {
        let detector = LLMDetector::new();
        let data = json!({
            "path": "/v1/chat/completions",
            "body": "test content"
        });
        
        let hash1 = detector.compute_hash(123, "test", &data);
        let hash2 = detector.compute_hash(123, "test", &data);
        
        assert_eq!(hash1, hash2);
    }
}
