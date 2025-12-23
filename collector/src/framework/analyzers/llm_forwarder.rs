use super::{Analyzer, AnalyzerError};
use crate::framework::runners::EventStream;
use async_trait::async_trait;
use futures::stream::StreamExt;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::time::{interval, Duration};

/// Configuration for the LLM forwarder
#[derive(Debug, Clone, Deserialize)]
pub struct ForwarderConfig {
    /// Server URL to forward events to
    pub server_url: String,
    /// Authentication token (Bearer)
    pub auth_token: String,
    /// Batch size before sending
    pub batch_size: usize,
    /// Flush interval in seconds
    pub flush_interval_secs: u64,
    /// Optional custom hostname (defaults to system hostname)
    pub hostname: Option<String>,
    /// Connection timeout in seconds
    pub timeout_secs: u64,
    /// Enable debug logging
    pub debug: bool,
    /// Initial flush delay for new processes (seconds) - quick feedback for dev
    pub initial_flush_secs: u64,
    /// Aggregation window for ongoing processes (seconds)
    pub aggregation_window_secs: u64,
}

impl Default for ForwarderConfig {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            auth_token: String::new(),
            batch_size: 10,
            flush_interval_secs: 5,
            hostname: None,
            timeout_secs: 10,
            debug: false,
            initial_flush_secs: 10,        // Quick feedback: 10 seconds
            aggregation_window_secs: 3600, // 1 hour window
        }
    }
}

impl ForwarderConfig {
    pub fn new(server_url: String, auth_token: String) -> Self {
        Self {
            server_url,
            auth_token,
            ..Default::default()
        }
    }

    pub fn with_batch_size(mut self, size: usize) -> Self {
        self.batch_size = size;
        self
    }

    pub fn with_flush_interval(mut self, secs: u64) -> Self {
        self.flush_interval_secs = secs;
        self
    }

    pub fn with_aggregation_window(mut self, secs: u64) -> Self {
        self.aggregation_window_secs = secs;
        self
    }

    pub fn with_hostname(mut self, hostname: String) -> Self {
        self.hostname = Some(hostname);
        self
    }

    pub fn with_debug(mut self) -> Self {
        self.debug = true;
        self
    }
}

/// Collector version
const COLLECTOR_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Payload sent to the server
#[derive(Debug, Serialize)]
pub struct ForwardPayload {
    /// Hostname of the machine
    pub hostname: String,
    /// Unique batch ID
    pub batch_id: String,
    /// Timestamp when batch was created (ms since epoch)
    pub timestamp: u64,
    /// Number of events in this batch
    pub event_count: usize,
    /// Collector version
    pub collector_version: String,
    /// OS info
    pub os_info: String,
    /// Connection errors since last successful send
    pub connection_errors: u32,
    /// The events themselves
    pub events: Vec<ForwardedEvent>,
}

/// A forwarded event with metadata (supports aggregation)
#[derive(Debug, Clone, Serialize)]
pub struct ForwardedEvent {
    /// Event timestamp (ns since boot) - last event in window
    pub timestamp: u64,
    /// Process ID
    pub pid: u32,
    /// Process command name
    pub comm: String,
    /// Detection category (last seen)
    pub category: Option<String>,
    /// LLM provider
    pub provider: Option<String>,
    /// Model name
    pub model: Option<String>,
    /// Tool name (for tool calls)
    pub tool_name: Option<String>,
    /// Full event data (last event)
    pub data: serde_json::Value,
    /// Process correlation ID: "{hostname}:{comm}:{provider}:{model}"
    pub process_id: String,
    /// Number of LLM calls aggregated in this window
    pub call_count: u32,
    /// Window start timestamp (ms since epoch)
    pub window_start: u64,
}

/// Aggregation key for grouping events by process+provider (not PID)
/// Model excluded: requests use 'gpt-4o-mini', responses use 'gpt-4o-mini-2024-07-18'
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
struct ProcessKey {
    comm: String,
    provider: String,
}

/// Aggregated event for a process
#[derive(Debug, Clone)]
struct AggregatedEvent {
    event: ForwardedEvent,
    first_seen: std::time::Instant,
    initial_sent: bool,
}

/// Shared state for the forwarder
struct ForwarderState {
    /// Aggregated events by process
    aggregates: std::collections::HashMap<ProcessKey, AggregatedEvent>,
    last_flush: std::time::Instant,
    /// Connection errors since last successful send
    connection_errors: u32,
    /// Last heartbeat time
    last_heartbeat: std::time::Instant,
    /// Initial registration sent
    registered: bool,
}

/// LLM Forwarder - forwards detected LLM events to a remote server
/// 
/// This analyzer:
/// - Buffers events until batch_size is reached or flush_interval expires
/// - Sends events via HTTP POST with Bearer authentication
/// - Passes through all events (non-blocking forwarding)
pub struct LLMForwarder {
    name: String,
    config: ForwarderConfig,
    state: Arc<Mutex<ForwarderState>>,
    hostname: String,
    /// Flag to track if background task is started
    background_started: Arc<std::sync::atomic::AtomicBool>,
}

impl LLMForwarder {
    /// Create a new LLM forwarder with the given configuration
    pub fn new(config: ForwarderConfig) -> Self {
        let hostname = config.hostname.clone().unwrap_or_else(|| {
            std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("HOST"))
                .unwrap_or_else(|_| {
                    // Try to get system hostname
                    std::process::Command::new("hostname")
                        .output()
                        .ok()
                        .and_then(|output| String::from_utf8(output.stdout).ok())
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                })
        });

        Self {
            name: "LLMForwarder".to_string(),
            config,
            state: Arc::new(Mutex::new(ForwarderState {
                aggregates: std::collections::HashMap::new(),
                last_flush: std::time::Instant::now(),
                connection_errors: 0,
                last_heartbeat: std::time::Instant::now(),
                registered: false,
            })),
            hostname,
            background_started: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Start the background flush task
    fn start_background_flush(&self) {
        // Only start once
        if self.background_started.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }

        let state = Arc::clone(&self.state);
        let config = self.config.clone();
        let hostname = self.hostname.clone();

        // Security warning for non-HTTPS
        if !config.server_url.starts_with("https://") {
            eprintln!("[LLMForwarder] ⚠️  WARNING: Using non-HTTPS URL - auth token and data sent in plaintext!");
            eprintln!("[LLMForwarder]    Use https:// in production to encrypt traffic");
        }

        tokio::spawn(async move {
            // Check every second for processes that need flushing
            let mut ticker = interval(Duration::from_secs(1));
            
            // Create HTTP client
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(config.timeout_secs))
                .build() 
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[LLMForwarder] Failed to create HTTP client: {}", e);
                    return;
                }
            };

            // Get OS info once
            let os_info = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
            
            // Send initial registration
            eprintln!("[LLMForwarder] Registering host {} (v{}) with {}", hostname, COLLECTOR_VERSION, config.server_url);
            match Self::send_batch_with_state(&client, &config, &hostname, &os_info, vec![], &state).await {
                Ok(_) => {
                    eprintln!("[LLMForwarder] Host registered successfully");
                    state.lock().await.registered = true;
                }
                Err(e) => {
                    eprintln!("[LLMForwarder] ERROR registering host: {}", e);
                    state.lock().await.connection_errors += 1;
                }
            }

            loop {
                ticker.tick().await;
                
                let (events_to_send, needs_heartbeat) = {
                    let mut s = state.lock().await;
                    let now = std::time::Instant::now();
                    let mut to_send = Vec::new();
                    let mut keys_to_update = Vec::new();
                    
                    for (key, agg) in s.aggregates.iter() {
                        let elapsed = now.duration_since(agg.first_seen);
                        
                        // Flush if: initial not sent AND initial delay passed, OR aggregation window passed
                        let should_flush = if !agg.initial_sent {
                            elapsed >= Duration::from_secs(config.initial_flush_secs)
                        } else {
                            elapsed >= Duration::from_secs(config.aggregation_window_secs)
                        };
                        
                        if should_flush {
                            to_send.push(agg.event.clone());
                            keys_to_update.push(key.clone());
                        }
                    }
                    
                    // Mark as sent and reset for next window
                    for key in keys_to_update {
                        if let Some(agg) = s.aggregates.get_mut(&key) {
                            agg.initial_sent = true;
                            agg.first_seen = now;
                            agg.event.call_count = 0;
                            agg.event.window_start = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_millis() as u64;
                        }
                    }
                    
                    // Check if heartbeat needed (every hour)
                    let heartbeat_due = now.duration_since(s.last_heartbeat) >= Duration::from_secs(3600);
                    if heartbeat_due {
                        s.last_heartbeat = now;
                    }
                    
                    s.last_flush = now;
                    let is_empty = to_send.is_empty();
                    (to_send, heartbeat_due && is_empty)
                };

                // Send heartbeat if no events but heartbeat is due
                if needs_heartbeat {
                    eprintln!("[LLMForwarder] Sending hourly heartbeat");
                    match Self::send_batch_with_state(&client, &config, &hostname, &os_info, vec![], &state).await {
                        Ok(_) => eprintln!("[LLMForwarder] Heartbeat sent"),
                        Err(e) => {
                            eprintln!("[LLMForwarder] ERROR sending heartbeat: {}", e);
                            state.lock().await.connection_errors += 1;
                        }
                    }
                }

                if !events_to_send.is_empty() {
                    let event_count = events_to_send.len();
                    let total_calls: u32 = events_to_send.iter().map(|e| e.call_count).sum();
                    eprintln!("[LLMForwarder] Sending batch: {} processes, {} total calls to {}", 
                             event_count, total_calls, config.server_url);
                    
                    match Self::send_batch_with_state(&client, &config, &hostname, &os_info, events_to_send, &state).await {
                        Ok(_) => eprintln!("[LLMForwarder] Batch sent successfully"),
                        Err(e) => {
                            eprintln!("[LLMForwarder] ERROR sending batch: {}", e);
                            state.lock().await.connection_errors += 1;
                        }
                    }
                }
            }
        });
    }

    /// Send a batch of events to the server with state tracking
    async fn send_batch_with_state(
        client: &reqwest::Client,
        config: &ForwarderConfig,
        hostname: &str,
        os_info: &str,
        events: Vec<ForwardedEvent>,
        state: &Arc<Mutex<ForwarderState>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let connection_errors = state.lock().await.connection_errors;
        
        let payload = ForwardPayload {
            hostname: hostname.to_string(),
            batch_id: uuid::Uuid::new_v4().to_string(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
            event_count: events.len(),
            collector_version: COLLECTOR_VERSION.to_string(),
            os_info: os_info.to_string(),
            connection_errors,
            events,
        };

        if config.debug {
            eprintln!("[LLMForwarder] Sending batch {} with {} events to {}", 
                     payload.batch_id, payload.event_count, config.server_url);
        }

        let response = client
            .post(&config.server_url)
            .header("Authorization", format!("Bearer {}", config.auth_token))
            .header("Content-Type", "application/json")
            .header("User-Agent", "agentsight-forwarder/0.1")
            .json(&payload)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(format!("Server returned {}: {}", status, body).into());
        }

        // Reset connection errors on success
        state.lock().await.connection_errors = 0;

        if config.debug {
            eprintln!("[LLMForwarder] Batch {} sent successfully", payload.batch_id);
        }

        Ok(())
    }

    /// Extract detection metadata from event data
    fn extract_detection(data: &serde_json::Value) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
        if let Some(detection) = data.get("_detection") {
            let category = detection.get("category").and_then(|v| v.as_str()).map(String::from);
            let provider = detection.get("provider").and_then(|v| v.as_str()).map(String::from);
            let model = detection.get("model").and_then(|v| v.as_str()).map(String::from);
            let tool_name = detection.get("tool_name").and_then(|v| v.as_str()).map(String::from);
            (category, provider, model, tool_name)
        } else {
            (None, None, None, None)
        }
    }
}

#[async_trait]
impl Analyzer for LLMForwarder {
    async fn process(&mut self, stream: EventStream) -> Result<EventStream, AnalyzerError> {
        // Start background flush task
        self.start_background_flush();

        let state = Arc::clone(&self.state);
        let hostname = self.hostname.clone();

        let processed_stream = stream.then(move |event| {
            let state = Arc::clone(&state);
            let hostname = hostname.clone();

            async move {
                // Only forward llm_detector events
                if event.source == "llm_detector" {
                    let (category, provider, model, tool_name) = Self::extract_detection(&event.data);
                    
                    // Check if this is an HTTP header pre-detection (from_raw_ssl: false)
                    // These are duplicates - the same call will be detected again from SSL body
                    let from_raw_ssl = event.data.get("_detection")
                        .and_then(|d| d.get("from_raw_ssl"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    
                    if !from_raw_ssl && provider.is_none() {
                        // Skip HTTP header detection without provider - SSL body will capture it
                        return event;
                    }
                    
                    let provider_str = provider.clone().unwrap_or_else(|| "unknown".to_string());
                    
                    // Build process_id using stable signature (survives restarts)
                    // Model excluded from key: requests='gpt-4o-mini', responses='gpt-4o-mini-2024-07-18'
                    let process_id = format!("{}:{}:{}", hostname, event.comm, provider_str);
                    
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as u64;

                    // Key by process+provider, not PID (stable across restarts)
                    let key = ProcessKey {
                        comm: event.comm.clone(),
                        provider: provider_str.clone(),
                    };

                    let mut s = state.lock().await;
                    
                    if let Some(agg) = s.aggregates.get_mut(&key) {
                        // Update existing aggregate
                        agg.event.timestamp = event.timestamp;
                        agg.event.category = category;
                        agg.event.provider = provider;
                        agg.event.model = model;
                        agg.event.tool_name = tool_name;
                        agg.event.data = event.data.clone();
                        agg.event.call_count += 1;
                    } else {
                        // Create new aggregate
                        let forwarded = ForwardedEvent {
                            timestamp: event.timestamp,
                            pid: event.pid,
                            comm: event.comm.clone(),
                            category,
                            provider,
                            model,
                            tool_name,
                            data: event.data.clone(),
                            process_id,
                            call_count: 1,
                            window_start: now_ms,
                        };
                        s.aggregates.insert(key, AggregatedEvent {
                            event: forwarded,
                            first_seen: std::time::Instant::now(),
                            initial_sent: false,
                        });
                    }
                }

                // Always pass through the event
                event
            }
        });

        Ok(Box::pin(processed_stream))
    }

    fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_builder() {
        let config = ForwarderConfig::new(
            "https://example.com/events".to_string(),
            "secret-token".to_string(),
        )
        .with_batch_size(20)
        .with_flush_interval(10)
        .with_hostname("test-host".to_string())
        .with_debug();

        assert_eq!(config.server_url, "https://example.com/events");
        assert_eq!(config.auth_token, "secret-token");
        assert_eq!(config.batch_size, 20);
        assert_eq!(config.flush_interval_secs, 10);
        assert_eq!(config.hostname, Some("test-host".to_string()));
        assert!(config.debug);
    }

    #[test]
    fn test_extract_detection() {
        let data = serde_json::json!({
            "_detection": {
                "category": "llm_request",
                "provider": "openai",
                "model": "gpt-4",
                "tool_name": null
            }
        });

        let (category, provider, model, tool_name) = LLMForwarder::extract_detection(&data);
        
        assert_eq!(category, Some("llm_request".to_string()));
        assert_eq!(provider, Some("openai".to_string()));
        assert_eq!(model, Some("gpt-4".to_string()));
        assert_eq!(tool_name, None);
    }

    #[test]
    fn test_payload_serialization() {
        let payload = ForwardPayload {
            hostname: "test-host".to_string(),
            batch_id: "test-batch".to_string(),
            timestamp: 1234567890,
            event_count: 1,
            collector_version: "0.1.0".to_string(),
            os_info: "linux x86_64".to_string(),
            connection_errors: 0,
            events: vec![ForwardedEvent {
                timestamp: 1000000,
                pid: 123,
                comm: "test".to_string(),
                category: Some("llm_request".to_string()),
                provider: Some("openai".to_string()),
                model: Some("gpt-4".to_string()),
                tool_name: None,
                data: serde_json::json!({"test": "data"}),
                process_id: "test-host:test:openai:gpt-4".to_string(),
                call_count: 5,
                window_start: 1234560000,
            }],
        };

        let json = serde_json::to_string(&payload).unwrap();
        assert!(json.contains("test-host"));
        assert!(json.contains("llm_request"));
        assert!(json.contains("openai"));
        assert!(json.contains("call_count"));
        assert!(json.contains("process_id"));
        assert!(json.contains("collector_version"));
        assert!(json.contains("os_info"));
    }
}
