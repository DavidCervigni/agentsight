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

    pub fn with_hostname(mut self, hostname: String) -> Self {
        self.hostname = Some(hostname);
        self
    }

    pub fn with_debug(mut self) -> Self {
        self.debug = true;
        self
    }
}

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
    /// The events themselves
    pub events: Vec<ForwardedEvent>,
}

/// A forwarded event with metadata
#[derive(Debug, Serialize)]
pub struct ForwardedEvent {
    /// Event timestamp (ns since boot)
    pub timestamp: u64,
    /// Process ID
    pub pid: u32,
    /// Process command name
    pub comm: String,
    /// Detection category
    pub category: Option<String>,
    /// LLM provider
    pub provider: Option<String>,
    /// Model name
    pub model: Option<String>,
    /// Tool name (for tool calls)
    pub tool_name: Option<String>,
    /// Full event data
    pub data: serde_json::Value,
}

/// Shared state for the forwarder
struct ForwarderState {
    buffer: Vec<ForwardedEvent>,
    last_flush: std::time::Instant,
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
                buffer: Vec::new(),
                last_flush: std::time::Instant::now(),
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

        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(config.flush_interval_secs));
            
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

            loop {
                ticker.tick().await;
                
                let events = {
                    let mut s = state.lock().await;
                    if s.buffer.is_empty() {
                        continue;
                    }
                    s.last_flush = std::time::Instant::now();
                    std::mem::take(&mut s.buffer)
                };

                if let Err(e) = Self::send_batch(&client, &config, &hostname, events).await {
                    eprintln!("[LLMForwarder] Failed to send batch: {}", e);
                }
            }
        });
    }

    /// Send a batch of events to the server
    async fn send_batch(
        client: &reqwest::Client,
        config: &ForwarderConfig,
        hostname: &str,
        events: Vec<ForwardedEvent>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let payload = ForwardPayload {
            hostname: hostname.to_string(),
            batch_id: uuid::Uuid::new_v4().to_string(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
            event_count: events.len(),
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
        let config = self.config.clone();
        let hostname = self.hostname.clone();

        // Create HTTP client for immediate flushes
        let client = Arc::new(
            reqwest::Client::builder()
                .timeout(Duration::from_secs(config.timeout_secs))
                .build()
                .unwrap_or_default()
        );

        let processed_stream = stream.then(move |event| {
            let state = Arc::clone(&state);
            let config = config.clone();
            let hostname = hostname.clone();
            let client = Arc::clone(&client);

            async move {
                // Only forward llm_detector events
                if event.source == "llm_detector" {
                    let (category, provider, model, tool_name) = Self::extract_detection(&event.data);

                    let forwarded = ForwardedEvent {
                        timestamp: event.timestamp,
                        pid: event.pid,
                        comm: event.comm.clone(),
                        category,
                        provider,
                        model,
                        tool_name,
                        data: event.data.clone(),
                    };

                    // Add to buffer and check if we need to flush
                    let should_flush = {
                        let mut s = state.lock().await;
                        s.buffer.push(forwarded);
                        s.buffer.len() >= config.batch_size
                    };

                    // Flush if batch size reached
                    if should_flush {
                        let events = {
                            let mut s = state.lock().await;
                            s.last_flush = std::time::Instant::now();
                            std::mem::take(&mut s.buffer)
                        };

                        if let Err(e) = Self::send_batch(&client, &config, &hostname, events).await {
                            eprintln!("[LLMForwarder] Failed to send batch: {}", e);
                        }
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
            events: vec![ForwardedEvent {
                timestamp: 1000000,
                pid: 123,
                comm: "test".to_string(),
                category: Some("llm_request".to_string()),
                provider: Some("openai".to_string()),
                model: Some("gpt-4".to_string()),
                tool_name: None,
                data: serde_json::json!({"test": "data"}),
            }],
        };

        let json = serde_json::to_string(&payload).unwrap();
        assert!(json.contains("test-host"));
        assert!(json.contains("llm_request"));
        assert!(json.contains("openai"));
    }
}
