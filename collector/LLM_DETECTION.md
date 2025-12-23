# LLM Detection & Forwarding

The LLM Detector is a powerful analyzer that identifies LLM (Large Language Model), MCP (Model Context Protocol), and A2A (Agent-to-Agent) traffic from HTTP events. Combined with the LLM Forwarder, it enables real-time monitoring and forwarding of AI/agent activity to a remote server.

## Overview

The LLM detection system provides:
- **Automatic detection** of LLM API calls (OpenAI, Anthropic, Cohere, Ollama, etc.)
- **MCP protocol detection** for tool calls, resource reads, and prompt operations
- **A2A protocol detection** for agent-to-agent communication
- **Tool call detection** in various formats (OpenAI function calling, Anthropic tool_use)
- **Deduplication** to prevent duplicate events from being processed
- **Batched forwarding** to a remote server with authentication

## Command Line Usage

### Basic LLM Detection

```bash
# Enable LLM detection with default settings
./agentsight trace --llm-detect

# With custom deduplication TTL (default: 5 seconds)
./agentsight trace --llm-detect --dedupe-ttl 10

# Filter by process and enable LLM detection
./agentsight trace -c claude --llm-detect
```


Example:

```bash 
sudo ./target/release/agentsight trace --llm-detect --process false --forward-url "https://dev1.twsforge.com/events" --forward-token "your-secret-token"
```

### Forwarding to a Remote Server

```bash
# Forward detected events to a server
./agentsight trace --llm-detect \
  --forward-url "https://your-server.com/api/events" \
  --forward-token "your-auth-token"

# With custom batch settings
./agentsight trace --llm-detect \
  --forward-url "https://your-server.com/api/events" \
  --forward-token "your-auth-token" \
  --forward-batch-size 20 \
  --forward-flush-interval 10

# Using environment variable for token
export FORWARD_TOKEN="your-auth-token"
./agentsight trace --llm-detect \
  --forward-url "https://your-server.com/api/events"
```

### Combined with HTTP Filtering

```bash
# Detect LLM traffic but exclude health checks
./agentsight trace --llm-detect \
  --http-filter "request.path_prefix=/health" \
  --forward-url "https://server.com/events" \
  --forward-token "$TOKEN"
```

## Detection Categories

The detector identifies the following categories of traffic:

### LLM API Calls

| Category | Description | Detection Patterns |
|----------|-------------|-------------------|
| `llm_request` | LLM API request | Path: `/v1/chat/completions`, `/v1/messages`, etc. Body: `"messages"`, `"role"`, `"prompt"` |
| `llm_response` | LLM API response | Body: `"choices"`, `"delta"`, `"content_block"`, `"finish_reason"` |

### MCP (Model Context Protocol)

| Category | Description | Detection Patterns |
|----------|-------------|-------------------|
| `mcp_tool_call` | Tool invocation | `"method":"tools/call"` |
| `mcp_tool_list` | Tool listing | `"method":"tools/list"` |
| `mcp_tool_result` | Tool result | `"result"` with `"content"` |
| `mcp_resource_read` | Resource read | `"method":"resources/read"` |
| `mcp_prompt_get` | Prompt retrieval | `"method":"prompts/get"` |

### A2A (Agent-to-Agent)

| Category | Description | Detection Patterns |
|----------|-------------|-------------------|
| `a2a_task_send` | Task submission | `"method":"tasks/send"` |
| `a2a_task_get` | Task retrieval | `"method":"tasks/get"` |
| `a2a_message` | Generic agent message | JSON-RPC with `"agent"` or `"task"` |

### Tool Calls

| Category | Description | Detection Patterns |
|----------|-------------|-------------------|
| `tool_call` | Tool invocation | `"tool_calls"`, `"function_call"`, `"tool_use"` |
| `tool_result` | Tool result | `"tool_call_id"`, `"tool_result"` |

## Provider Detection

The detector automatically identifies the LLM provider:

| Provider | Detection Patterns |
|----------|-------------------|
| OpenAI | Path contains `openai`, model starts with `gpt-`, body has `"choices"` |
| Anthropic | Path contains `anthropic`, model contains `claude`, body has `content_block` |
| Cohere | Path contains `cohere` |
| Ollama | Path contains `/api/generate` or `/api/chat` |

## Deduplication

The detector includes built-in deduplication to prevent processing the same event multiple times:

- **Hash-based**: Events are hashed based on PID, command, path, method, and normalized body content
- **TTL-based**: Duplicates are detected within a configurable time window (default: 5 seconds)
- **Timestamp normalization**: Timestamps and UUIDs in the body are normalized before hashing

### Deduplication Configuration

```bash
# Set deduplication TTL to 10 seconds
./agentsight trace --llm-detect --dedupe-ttl 10
```

## Forwarding Protocol

When forwarding is enabled, events are sent as HTTP POST requests:

### Request Format

```http
POST /api/events HTTP/1.1
Host: your-server.com
Authorization: Bearer your-auth-token
Content-Type: application/json
User-Agent: agentsight-forwarder/0.1
```

### Payload Format

```json
{
  "hostname": "machine-hostname",
  "batch_id": "uuid-v4",
  "timestamp": 1703232000000,
  "event_count": 5,
  "collector_version": "0.1.0",
  "os_info": "linux x86_64",
  "connection_errors": 0,
  "events": [
    {
      "timestamp": 123456789,
      "pid": 1234,
      "comm": "node",
      "process_id": "machine-hostname:node:openai:gpt-4",
      "call_count": 15,
      "window_start": 1703228400,
      "category": "llm_request",
      "provider": "openai",
      "model": "gpt-4",
      "tool_name": null,
      "data": {
        "message_type": "request",
        "path": "/v1/chat/completions",
        "body": "...",
        "_detection": {
          "category": "llm_request",
          "provider": "openai",
          "model": "gpt-4",
          "content_hash": 12345678901234
        }
      }
    }
  ]
}
```

### Host Registration & Heartbeat

The collector automatically registers with the server:

- **On startup**: Sends registration with `collector_version` and `os_info` (empty events array)
- **Hourly heartbeat**: If no events, sends empty batch to keep host alive
- **Connection errors**: Tracked locally, reported in next successful batch

The server maintains a `collector_hosts` table tracking:
- Which hosts are running the collector
- When each host was last seen
- Collector version and OS info
- Accumulated connection errors

### Process-Level Aggregation

Events are aggregated by usage pattern (identified by `hostname:comm:provider:model`), not per LLM call or PID:

- **Stable across restarts**: Same app calling same model = same entry
- **Initial flush**: 10 seconds after first event (for dev feedback)
- **Ongoing window**: 1 hour aggregation windows
- **call_count**: Number of LLM calls in this aggregation window
- **window_start**: Unix timestamp when the aggregation window started

This reduces network traffic significantly while maintaining visibility. Note: Different Python scripts calling the same model on the same host will merge - enhanced eBPF with `cmdline`/`cwd` will address this.

### Batching Behavior

Events are aggregated by usage pattern (`hostname:comm:provider:model`) and flushed periodically:

- **Initial flush**: 10 seconds after first event for quick dev feedback
- **Ongoing window**: Every 1 hour for long-running processes
- Single event per usage pattern per window, with `call_count` showing total LLM calls
- **Survives restarts**: Same app with same model = same aggregation bucket

## Event Enrichment

Detected events are enriched with a `_detection` field:

```json
{
  "_detection": {
    "category": "llm_request",
    "provider": "openai",
    "model": "gpt-4",
    "tool_name": null,
    "method": null,
    "content_hash": 12345678901234567890
  }
}
```

## CLI Reference

### LLM Detection Options

| Option | Description | Default |
|--------|-------------|---------|
| `--llm-detect` | Enable LLM/MCP/A2A detection | disabled |
| `--dedupe-ttl <SECS>` | Deduplication time window | 5 |

### Forwarding Options

| Option | Description | Default |
|--------|-------------|---------|
| `--forward-url <URL>` | Server URL for forwarding | - |
| `--forward-token <TOKEN>` | Bearer auth token (or `FORWARD_TOKEN` env) | - |
| `--forward-batch-size <N>` | Events per batch | 10 |
| `--forward-flush-interval <SECS>` | Max time between sends | 5 |

## Examples

### Monitor Claude Code Agent

```bash
./agentsight trace -c claude --llm-detect \
  --forward-url "https://monitor.example.com/events" \
  --forward-token "$FORWARD_TOKEN"
```

### Monitor All LLM Traffic with Debug Output

```bash
./agentsight trace --llm-detect --server --server-port 8080
```

### Production Setup with Rotation

```bash
./agentsight trace -c node --llm-detect \
  --rotate-logs --max-log-size 100 \
  --forward-url "https://prod-monitor.example.com/events" \
  --forward-token "$FORWARD_TOKEN" \
  --forward-batch-size 50 \
  --forward-flush-interval 10 \
  -q
```

## Metrics

On shutdown (Ctrl+C), the detector prints metrics:

```
[LLMDetector Global Metrics] Total: 1000, Detected: 150, Deduplicated: 25, LLM: 100, MCP: 30, A2A: 10, Tools: 35
```

| Metric | Description |
|--------|-------------|
| Total | Total HTTP events processed |
| Detected | Events matching detection patterns |
| Deduplicated | Events skipped due to deduplication |
| LLM | LLM request/response events |
| MCP | MCP protocol events |
| A2A | Agent-to-agent events |
| Tools | Tool call/result events |

## Building for ARM64 Linux

To build a standalone binary for ARM64 Linux:

```bash
# Add target
rustup target add aarch64-unknown-linux-gnu

# Build (requires cross-compilation toolchain)
cd collector
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    cargo build --release --target aarch64-unknown-linux-gnu

# Binary location
ls target/aarch64-unknown-linux-gnu/release/agentsight
```

Or use Docker with cross:

```bash
cargo install cross
cross build --release --target aarch64-unknown-linux-gnu
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    SSL Traffic (eBPF)                        │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    SSE Processor                             │
│              (Merge chunked responses)                       │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    HTTP Parser                               │
│           (Parse HTTP request/response)                      │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    HTTP Filter                               │
│              (Exclude unwanted traffic)                      │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    LLM Detector                              │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │ 1. Categorize: LLM / MCP / A2A / Tool                   │ │
│  │ 2. Extract: provider, model, tool_name                  │ │
│  │ 3. Deduplicate: hash-based with TTL                     │ │
│  │ 4. Enrich: Add _detection metadata                      │ │
│  └─────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    LLM Forwarder                             │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │ 1. Buffer events (batch_size or flush_interval)        │ │
│  │ 2. POST to server with Bearer auth                      │ │
│  │ 3. Pass through all events                              │ │
│  └─────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│              File Logger / Console Output                    │
└─────────────────────────────────────────────────────────────┘
```
