#!/usr/bin/env python3
"""Minimal stub server for testing agentsight LLM event forwarding."""

import json
import socket
from http.server import HTTPServer, BaseHTTPRequestHandler
from datetime import datetime

def get_local_ip():
    """Get local IP that's reachable from Colima VM."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

class EventHandler(BaseHTTPRequestHandler):
    stats = {"events": 0, "processes": set(), "hosts": {}}
    verbose = True  # Set to False for compact output
    
    def do_POST(self):
        if self.path == "/rest/v1/rpc/ingest_llm_events":
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"
            body = json.loads(raw)
            
            hostname = body.get("hostname", "unknown")
            batch_id = body.get("batch_id", "")[:8]
            batch_ts = body.get("timestamp", 0)
            events = body.get("events", [])
            collector_version = body.get("collector_version", "?")
            os_info = body.get("os_info", "?")
            connection_errors = body.get("connection_errors", 0)
            
            # Track hosts
            if hostname not in self.stats["hosts"]:
                self.stats["hosts"][hostname] = {"version": collector_version, "os": os_info, "first_seen": datetime.now()}
                print(f"\n{'*'*80}")
                print(f"[{datetime.now().strftime('%H:%M:%S')}] NEW HOST REGISTERED: {hostname}")
                print(f"  Version: {collector_version} | OS: {os_info}")
                print(f"{'*'*80}")
            
            self.stats["hosts"][hostname]["last_seen"] = datetime.now()
            
            print(f"\n{'='*80}")
            print(f"[{datetime.now().strftime('%H:%M:%S')}] BATCH {batch_id} from {hostname}")
            print(f"  Version: {collector_version} | OS: {os_info}")
            print(f"  Timestamp: {batch_ts} | Events: {len(events)} | Conn Errors: {connection_errors}")
            
            if self.verbose and len(events) > 0:
                print(f"\n  RAW PAYLOAD ({len(raw)} bytes):")
                print(f"  {json.dumps(body, indent=2)[:2000]}{'...' if len(raw) > 2000 else ''}")
            
            if len(events) == 0:
                print(f"  (Heartbeat - no events)")
            else:
                print(f"\n  EVENTS:")
            for i, e in enumerate(events):
                pid = e.get("pid")
                comm = e.get("comm", "?")
                provider = e.get("provider") or "(none)"
                model = e.get("model") or "(none)"
                category = e.get("category") or "(none)"
                call_count = e.get("call_count", 1)
                window_start = e.get("window_start", 0)
                # process_id format: hostname:comm:provider:model (stable across restarts)
                # Signature format: hostname:comm:provider (model excluded from key)
                process_id = e.get("process_id", f"{hostname}:{comm}:{provider}")
                
                # Track unique usage patterns (not PIDs)
                self.stats["processes"].add(process_id)
                self.stats["events"] += call_count
                
                print(f"\n  [{i+1}] {category}")
                print(f"      Process: {comm} (PID {pid})")
                print(f"      Provider: {provider} | Model: {model}")
                print(f"      Calls: {call_count} | Window: {window_start}")
                print(f"      Signature: {process_id}")
                
                # Show data details
                data = e.get("data", {})
                if isinstance(data, dict) and self.verbose:
                    detection = data.get("_detection", {})
                    if detection:
                        print(f"      Detection: {json.dumps(detection)}")
                    extracted = data.get("_extracted_body", "")
                    if extracted:
                        print(f"      Body: {extracted[:200]}{'...' if len(extracted) > 200 else ''}")
            
            print(f"\n  {'─'*70}")
            print(f"  SESSION TOTALS: {self.stats['events']} calls, {len(self.stats['processes'])} unique processes")
            for proc in sorted(self.stats['processes']):
                print(f"    • {proc}")
            
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "success": True,
                "events_inserted": len(events),
                "inventories_discovered": 0,
                "inventories_updated": 1
            }).encode())
        else:
            self.send_response(404)
            self.end_headers()
    
    def log_message(self, format, *args): pass

if __name__ == "__main__":
    port = 8080
    ip = get_local_ip()
    print(f"""
╔══════════════════════════════════════════════════════════════════════╗
║  agentsight Event Receiver Stub                                      ║
╠══════════════════════════════════════════════════════════════════════╣
║  Listening: http://{ip}:{port}                                        
╠══════════════════════════════════════════════════════════════════════╣
║  Run collector with:                                                 ║
║                                                                      ║
║  sudo ./target/release/agentsight trace --llm-detect \\              ║
║    --forward-url "http://{ip}:{port}/rest/v1/rpc/ingest_llm_events" \\
║    --forward-token "your-token"                                      ║
╚══════════════════════════════════════════════════════════════════════╝
""")
    HTTPServer(("0.0.0.0", port), EventHandler).serve_forever()
