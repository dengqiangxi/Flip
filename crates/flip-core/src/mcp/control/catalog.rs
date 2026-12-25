use super::{
    McpPromptArgSpec, McpPromptRendered, McpPromptSpec, McpResourceSpec, McpRuntime, McpToolSpec,
};

impl McpRuntime {
    pub fn tool_catalog(&self) -> Vec<McpToolSpec> {
        let expose_config = self
            .store
            .get_settings()
            .map(|s| s.mcp.expose_config_tools)
            .unwrap_or(false);

        let mut tools = vec![
            McpToolSpec {
                name: "list_groups".into(),
                description: "List saved host groups with hierarchical paths (e.g. 'ts', 'ts/es') and host counts.".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "list_hosts".into(),
                description: "List saved SSH hosts with groupName/groupPath and metadata summary (never returns credentials). Supports filtering by group, query, or tag.".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string", "description": "Optional group name, hierarchical path (e.g. 'ts' or 'ts/es'), or groupId; parent group matches nested child groups" },
                        "query": { "type": "string", "description": "Optional case-insensitive substring match against label, address, groupPath, or tags" },
                        "tag": { "type": "string", "description": "Optional exact tag filter" }
                    }
                }),
            },
            McpToolSpec {
                name: "get_host".into(),
                description: "Get sanitized configuration summary for a host by hostId or label (with optional group disambiguator; never returns credentials).".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string", "description": "Optional group name/path to disambiguate duplicate host labels across groups" }
                    }
                }),
            },
            McpToolSpec {
                name: "get_host_knowledge".into(),
                description: "Get structured, group-inherited operational knowledge (role summary, services, log paths, runbooks, guardrails) for a host. Requires dedicated 'knowledge:read' scope and obeys all host/group/PROD visibility policies; outputs are defensively redacted.".into(),
                scope: "knowledge:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string", "description": "Optional group name/path to disambiguate duplicate host labels across groups" }
                    }
                }),
            },
            McpToolSpec {
                name: "list_snippets".into(),
                description: "List saved reusable command snippets with optional query/tag filter.".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "tag": { "type": "string" }
                    }
                }),
            },
            McpToolSpec {
                name: "list_port_forwards".into(),
                description: "List saved SSH port-forwarding rules merged with live runtime status (needed to obtain ruleId for start/stop_port_forward).".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "list_sessions".into(),
                description: "List active local and SSH terminal sessions.".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "read_terminal_output".into(),
                description: "Read recent terminal output tail (or incremental output since `sinceOffset`) bounded by maxLines and maxBytes; returns `nextOffset` for follow-up incremental reads (strips ANSI/OSC by default; sets truncated=true when capped).".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "sinceOffset": { "type": "integer", "minimum": 0, "description": "Optional byte offset from a prior read/wait/send_input `nextOffset` to return only newly written output" },
                        "maxLines": { "type": "integer", "minimum": 1, "maximum": 10000 },
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI color and OSC control sequences (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "wait_for_session".into(),
                description: "Event-driven read-only wait for a terminal session until a regex pattern match, idle prompt, output quiet period, command/session exit, or OSC 7501 program status change. Never injects input; returns redacted bounded output, `nextOffset`, and `needsHumanInput` when a password/MFA prompt is detected.".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "until": {
                            "type": "string",
                            "enum": ["pattern", "prompt", "idle", "exit", "status_change"],
                            "description": "Wait condition: 'pattern' (regex match in output since `sinceOffset`), 'prompt' (idle shell prompt via OSC 133), 'idle' (output quiet for idleMs), 'exit' (command finish or session exit), or 'status_change' (OSC 7501 waiting/done/failed or command finish). Default 'idle' (or 'pattern' when `pattern` is provided)."
                        },
                        "pattern": { "type": "string", "description": "Optional regex pattern to match against ANSI-stripped output written since `sinceOffset` (e.g. '\\[y/N\\]|mysql>|>>>')" },
                        "sinceOffset": { "type": "integer", "minimum": 0, "description": "Optional byte offset cursor; when set, matches and returns incremental output since this offset" },
                        "idleMs": { "type": "integer", "minimum": 500, "maximum": 60000, "description": "Quiet duration in ms for until='idle' (default 2000)" },
                        "timeoutSecs": { "type": "integer", "minimum": 1, "maximum": 300, "description": "Maximum wait duration in seconds (default 30, max 300, bounded by RPC budget)" },
                        "maxTailBytes": { "type": "integer", "minimum": 256, "maximum": 65536, "description": "Maximum redacted output bytes returned (default 8192)" },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI/OSC control sequences from returned output (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "get_host_stats".into(),
                description: "Collect live CPU, memory, root disk usage, load average, and uptime from an active SSH terminal session.".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": {
                        "sessionId": { "type": "string" }
                    }
                }),
            },
            McpToolSpec {
                name: "get_group_stats".into(),
                description: "Concurrently collect live cluster health telemetry (unclamped Load/Core ratio, 1m/5m/15m load, optional true Linux CPU sampling, memory, multi-mount disk usage, and threshold alerts) across multiple SSH hosts (by group, hostIds, or sessionIds). Set onDemandConnect=true (requires sessions:write scope and PROD approval policy) to probe unconnected saved hosts via non-interactive SSH exec without opening terminal tabs.".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string", "description": "Group name or path (e.g. 'ts' or 'ts/es')" },
                        "hostIds": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit hostIds list" },
                        "sessionIds": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit active SSH sessionIds list" },
                        "includeSubgroups": { "type": "boolean", "description": "Include hosts in nested child groups (default true)" },
                        "query": { "type": "string", "description": "Filter group hosts by label/address/tag substring" },
                        "tag": { "type": "string", "description": "Filter group hosts by exact tag" },
                        "excludeLabels": { "type": "array", "items": { "type": "string" }, "description": "Exclude hosts matching these labels (e.g. ['gateway'])" },
                        "maxHosts": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum hosts to sample (default 12, max 100)" },
                        "onDemandConnect": { "type": "boolean", "description": "Open temporary non-interactive SSH exec connections to probe unconnected saved hosts without creating terminal tabs (default false; requires sessions:write scope and PROD policy approval)" },
                        "sampleTrueCpu": { "type": "boolean", "description": "Opt-in Linux /proc/stat instantaneous CPU sampling (~200ms delta); default false uses low-latency unclamped Load/Core ratio" }
                    }
                }),
            },
            McpToolSpec {
                name: "focus_session".into(),
                description: "Switch the flip UI to a session's tab/pane and optionally bring the flip window to the front for live demonstration.".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "bringToFront": { "type": "boolean", "description": "Raise and focus the flip window (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "search_command_history".into(),
                description: "Full-text search local FTS5 command history (secret commands excluded).".into(),
                scope: "history:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "hostId": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                    }
                }),
            },
            McpToolSpec {
                name: "list_session_logs".into(),
                description: "List recorded terminal session logs metadata (never returns encryption keys).".into(),
                scope: "logs:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "read_session_log".into(),
                description: "Read recorded terminal output text bounded by maxBytes (sets truncated=true when capped).".into(),
                scope: "logs:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["logId"],
                    "properties": {
                        "logId": { "type": "string" },
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI/OSC sequences (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "open_local_terminal".into(),
                description: "Open a new local terminal session in flip (appears as an MCP-badged tab).".into(),
                scope: "sessions:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "cwd": { "type": "string" },
                        "cols": { "type": "integer" },
                        "rows": { "type": "integer" },
                        "bringToFront": { "type": "boolean", "description": "Raise the flip window so user can watch live (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "connect_host".into(),
                description: "Connect to a saved SSH host by hostId or label (+ optional group), waits for SSH shell readiness by default, and opens/focuses an MCP-badged tab in flip.".into(),
                scope: "sessions:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string", "description": "Optional group name/path (e.g. 'ts') to disambiguate hosts with identical labels" },
                        "reuseExisting": { "type": "boolean", "description": "If true (default), reuse and focus an already-running SSH session for this host instead of opening a duplicate tab" },
                        "bringToFront": { "type": "boolean", "description": "Raise the flip window so user can watch live (default true)" },
                        "waitReadySecs": { "type": "integer", "minimum": 0, "maximum": 60, "description": "Wait up to N seconds for SSH handshake & shell prompt readiness before returning (default 15)" },
                        "cols": { "type": "integer" },
                        "rows": { "type": "integer" }
                    }
                }),
            },
            McpToolSpec {
                name: "open_group_split".into(),
                description: "Concurrently connect multiple SSH hosts (from a group like 'ts' / 'ts/es' or explicit hostIds) and tile them side-by-side into readable split-pane tab(s) in flip (auto-paginating into multiple split tabs when exceeding panesPerTab).".into(),
                scope: "sessions:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string", "description": "Group name or path (e.g. 'ts/es' or 'ts')" },
                        "hostIds": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit hostIds list instead of group" },
                        "includeSubgroups": { "type": "boolean", "description": "Include hosts in nested child groups such as 'ts/es' when querying 'ts' (default true)" },
                        "query": { "type": "string", "description": "Optional substring filter on host label, address, or tags" },
                        "tag": { "type": "string", "description": "Optional exact tag filter" },
                        "excludeLabels": { "type": "array", "items": { "type": "string" }, "description": "Optional list of host labels to exclude (e.g. ['gateway'])" },
                        "maxHosts": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum total hosts to connect (default 6, max 100)" },
                        "panesPerTab": { "type": "integer", "minimum": 1, "maximum": 6, "description": "Maximum split panes per tab before auto-paginating into additional split tabs (default 6, max 6)" },
                        "direction": { "type": "string", "enum": ["grid", "horizontal", "vertical"], "description": "Split layout arrangement (default 'grid')" },
                        "reuseExisting": { "type": "boolean", "description": "Reuse already-running SSH sessions for matching hosts (default true)" },
                        "bringToFront": { "type": "boolean", "description": "Raise flip window to front (default true)" },
                        "enableBroadcast": { "type": "boolean", "description": "Enable UI keyboard broadcast mode on the opened split tab(s) so user keystrokes go to all panes (default false)" },
                        "waitReadySecs": { "type": "integer", "minimum": 0, "maximum": 60, "description": "Wait up to N seconds for SSH readiness across all panes (default 15)" }
                    }
                }),
            },
            McpToolSpec {
                name: "close_session".into(),
                description: "Close an active terminal session (requires confirmation).".into(),
                scope: "sessions:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": { "sessionId": { "type": "string" } }
                }),
            },
            McpToolSpec {
                name: "run_command".into(),
                description: "Run a shell command in an active session with bounded timeout, real exit code, and clean ANSI-stripped output (requires UI confirmation). Supports execMode='pty' (default) or 'exec_only' (isolated SSH exec channel without PTY echo).".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId", "command"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "command": { "type": "string" },
                        "execMode": {
                            "type": "string",
                            "enum": ["pty", "exec_only"],
                            "description": "Execution channel mode: default 'pty' (uses active interactive terminal PTY); 'exec_only' runs on an isolated SSH exec channel without PTY echo pollution (SSH sessions only)"
                        },
                        "timeoutSecs": { "type": "integer", "minimum": 1, "maximum": 600 },
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI/OSC escape sequences and wrapper echo (default true)" },
                        "bringToFront": { "type": "boolean", "description": "Focus this terminal tab & raise flip window so user watches command run live (default false)" }
                    }
                }),
            },
            McpToolSpec {
                name: "broadcast_command".into(),
                description: "Execute a shell command across multiple cluster hosts (by group, hostIds, or sessionIds) with optional auto-connect & auto-split, parallel/canary/serial rollout strategy, single merged approval for mutating commands (auto-approved for read-only checks under smart policy), and automatic output-fingerprint grouping & outlier detection.".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["command"],
                    "properties": {
                        "command": { "type": "string", "description": "Shell command to run across all target hosts" },
                        "sessionIds": { "type": "array", "items": { "type": "string" }, "description": "Explicit active sessionIds to run on (skips group lookup)" },
                        "group": { "type": "string", "description": "Group name or path (e.g. 'ts' or 'ts/es')" },
                        "hostIds": { "type": "array", "items": { "type": "string" }, "description": "Explicit saved hostIds list" },
                        "includeSubgroups": { "type": "boolean", "description": "Include child groups when targeting a group (default true)" },
                        "query": { "type": "string", "description": "Optional substring filter on host label/address/tags" },
                        "tag": { "type": "string", "description": "Optional exact tag filter" },
                        "excludeLabels": { "type": "array", "items": { "type": "string" }, "description": "Exclude hosts matching these labels (e.g. ['gateway'])" },
                        "maxHosts": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum hosts to target (default 12, max 100)" },
                        "autoConnect": { "type": "boolean", "description": "Automatically SSH-connect group hosts that are not already running (default true)" },
                        "autoSplit": { "type": "boolean", "description": "Tile group hosts into split-pane tab(s) in flip so user watches live (default true)" },
                        "panesPerTab": { "type": "integer", "minimum": 1, "maximum": 6, "description": "Max panes per split tab when autoSplit=true (default 6)" },
                        "direction": { "type": "string", "enum": ["grid", "horizontal", "vertical"], "description": "Split layout when autoSplit=true (default 'grid')" },
                        "waitReadySecs": { "type": "integer", "minimum": 0, "maximum": 60, "description": "Wait up to N seconds for newly opened SSH sessions to reach Running (default 15)" },
                        "strategy": { "type": "string", "enum": ["parallel", "canary", "serial"], "description": "Execution strategy: default 'parallel' for read-only commands, 'canary' (node 0 first, then parallel rest) for mutating commands; 'serial' for one-by-one rolling execution" },
                        "execMode": { "type": "string", "enum": ["interactive_pty", "exec_only", "auto"], "description": "Execution channel mode: default 'interactive_pty' (preserves existing shell cwd/env and local PTY compatibility); 'exec_only' uses independent SSH exec channels; 'auto' prefers SSH exec and only falls back to a confirmed idle non-private interactive PTY if exec is explicitly rejected before start" },
                        "failFast": { "type": "boolean", "description": "Stop before remaining hosts on first failure (default true for canary/serial, false for parallel)" },
                        "timeoutSecs": { "type": "integer", "minimum": 1, "maximum": 600 },
                        "maxBytesPerHost": { "type": "integer", "minimum": 1, "maximum": 262144, "description": "Max output bytes kept per host (default 32768)" },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI/OSC escape codes and wrapper echo (default true)" },
                        "bringToFront": { "type": "boolean", "description": "Bring flip window to front so user watches cluster run live (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "send_input".into(),
                description: "Send raw keystrokes to an active session and return `nextOffset` (supports optional time-limited single-session interactive lease on all environments when explicitly granted by the user; dangerous commands still require confirmation).".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId", "data"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "data": { "type": "string" }
                    }
                }),
            },
            McpToolSpec {
                name: "send_and_expect".into(),
                description: "Interactive PTY helper: send raw input/keystrokes, wait for a regex `pattern`, idle prompt, output quiet period, command/session exit, or status change, and return redacted incremental output since right before sending (supports time-limited single-session interactive lease on all environments when explicitly granted by the user; flags `needsHumanInput=true` on password/MFA prompts).".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId", "data"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "data": { "type": "string", "description": "Raw text or control keys to send (e.g. 'mysql -u app\\r', 'y\\n', '\\u0003')" },
                        "until": {
                            "type": "string",
                            "enum": ["pattern", "prompt", "idle", "exit", "status_change"],
                            "description": "Wait condition after sending (defaults to 'pattern' when `pattern` is set, otherwise 'idle')"
                        },
                        "pattern": { "type": "string", "description": "Optional regex pattern to match in incremental ANSI-stripped output after sending (e.g. 'mysql>|>>>|\\[y/N\\]')" },
                        "idleMs": { "type": "integer", "minimum": 500, "maximum": 60000, "description": "Quiet duration in ms for until='idle' (default 1500)" },
                        "timeoutSecs": { "type": "integer", "minimum": 1, "maximum": 300, "description": "Maximum wait duration in seconds (default 30, max 300)" },
                        "maxTailBytes": { "type": "integer", "minimum": 256, "maximum": 65536, "description": "Maximum redacted incremental output bytes returned (default 8192)" },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI/OSC control sequences from returned output (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "resize_session".into(),
                description: "Resize terminal columns and rows for an active session.".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId", "cols", "rows"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "cols": { "type": "integer", "minimum": 2, "maximum": 1000 },
                        "rows": { "type": "integer", "minimum": 1, "maximum": 500 }
                    }
                }),
            },
            McpToolSpec {
                name: "list_sftp_sessions".into(),
                description: "List active SFTP sessions (returns sftpId, hostId, label, cwd).".into(),
                scope: "sftp:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "open_sftp".into(),
                description: "Open (or reuse an existing) SFTP session for a saved host by hostId, label (+ optional group), or active SSH sessionId.".into(),
                scope: "sftp:read".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string" },
                        "reuseSessionId": { "type": "string", "description": "Optional active SSH sessionId to multiplex the SFTP channel over" }
                    }
                }),
            },
            McpToolSpec {
                name: "close_sftp".into(),
                description: "Close an active SFTP session by sftpId.".into(),
                scope: "sftp:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId"],
                    "properties": { "sftpId": { "type": "string" } }
                }),
            },
            McpToolSpec {
                name: "sftp_list".into(),
                description: "List remote directory entries over an active SFTP session.".into(),
                scope: "sftp:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId", "path"],
                    "properties": {
                        "sftpId": { "type": "string" },
                        "path": { "type": "string" }
                    }
                }),
            },
            McpToolSpec {
                name: "sftp_read_file".into(),
                description: "Read a remote text file over SFTP bounded by maxBytes (default 1 MiB, sets truncated=true when capped).".into(),
                scope: "sftp:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId", "remotePath"],
                    "properties": {
                        "sftpId": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 4194304 }
                    }
                }),
            },
            McpToolSpec {
                name: "sftp_write_file".into(),
                description: "Write text content to a remote file over SFTP with 5-point SHA-256 integrity checks, atomic posix-rename replacement, inline Diff preview in UI confirmation, and automatic hidden rotated .flip-bak.* backup (backup defaults to true; <= 4 MiB limit).".into(),
                scope: "sftp:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId", "remotePath", "content"],
                    "properties": {
                        "sftpId": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "content": { "type": "string" },
                        "backup": { "type": "boolean", "description": "If true (default) and target file exists, save a hidden rotated .flip-bak.* backup before overwriting" }
                    }
                }),
            },
            McpToolSpec {
                name: "sftp_patch_file".into(),
                description: "Safely patch specific text blocks inside an existing remote file over SFTP (exact search-and-replace with uniqueness check, 5-point integrity verification, atomic replacement, colored Diff approval card, and automatic hidden rotated .flip-bak.* backup). Preferred over sftp_write_file for large configs like nginx.conf.".into(),
                scope: "sftp:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId", "remotePath"],
                    "properties": {
                        "sftpId": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "oldText": { "type": "string", "description": "Shorthand single edit: exact existing text to replace" },
                        "newText": { "type": "string", "description": "Shorthand single edit: replacement text" },
                        "replaceAll": { "type": "boolean", "description": "For shorthand single edit: replace all occurrences (default false)" },
                        "edits": {
                            "type": "array",
                            "description": "Batch of atomic { oldText, newText, replaceAll? } hunks applied in order",
                            "items": {
                                "type": "object",
                                "required": ["oldText", "newText"],
                                "properties": {
                                    "oldText": { "type": "string" },
                                    "newText": { "type": "string" },
                                    "replaceAll": { "type": "boolean" }
                                }
                            }
                        },
                        "backup": { "type": "boolean", "description": "Save a hidden rotated .flip-bak.* backup before applying patch (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "broadcast_sftp_patch".into(),
                description: "Cluster-wide exact text patch of the same remote config file across a host group or hostIds over SFTP: pre-validates every host in memory before writing (aborting whole cluster on pre-check failure by default), presents ONE unified Diff approval card showing ALL distinct Diff groups, saves automatic hidden rotated .flip-bak.* backups, defaults to canary rollout (node 0 first), and optionally runs verifyCommand (e.g. 'nginx -t') with conflict-checked atomic rollback on verification failure.".into(),
                scope: "sftp:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["remotePath"],
                    "properties": {
                        "remotePath": { "type": "string", "description": "Remote config file path on each target host (e.g. '/etc/nginx/nginx.conf')" },
                        "group": { "type": "string", "description": "Group name or path (e.g. 'ts' or 'ts/es')" },
                        "hostIds": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit hostIds list" },
                        "includeSubgroups": { "type": "boolean", "description": "Include hosts in nested child groups (default true)" },
                        "query": { "type": "string", "description": "Optional substring filter on host label/address/tags" },
                        "tag": { "type": "string", "description": "Optional exact tag filter" },
                        "excludeLabels": { "type": "array", "items": { "type": "string" }, "description": "Exclude hosts matching these labels" },
                        "maxHosts": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum hosts to patch (default 12, max 100)" },
                        "oldText": { "type": "string", "description": "Shorthand single edit: exact existing text to replace" },
                        "newText": { "type": "string", "description": "Shorthand single edit: replacement text" },
                        "replaceAll": { "type": "boolean", "description": "For shorthand single edit: replace all occurrences (default false)" },
                        "edits": {
                            "type": "array",
                            "description": "Batch of atomic { oldText, newText, replaceAll? } hunks applied in order",
                            "items": {
                                "type": "object",
                                "required": ["oldText", "newText"],
                                "properties": {
                                    "oldText": { "type": "string" },
                                    "newText": { "type": "string" },
                                    "replaceAll": { "type": "boolean" }
                                }
                            }
                        },
                        "backup": { "type": "boolean", "description": "Save a hidden rotated .flip-bak backup on every host before patching (default true)" },
                        "abortOnPrecheckFail": { "type": "boolean", "description": "Abort the entire cluster patch before approval if any target host fails pre-check (default true)" },
                        "strategy": { "type": "string", "enum": ["canary", "parallel", "serial"], "description": "Rollout strategy (default 'canary': patch & verify node 0 first, then fan out remaining nodes)" },
                        "failFast": { "type": "boolean", "description": "Stop before remaining hosts if a node fails patch or verification (default true for canary/serial, false for parallel)" },
                        "verifyCommand": { "type": "string", "description": "Optional validation command executed over SSH after patching each host (e.g. 'nginx -t'); requires sessions:exec scope" },
                        "rollbackOnVerifyFail": { "type": "boolean", "description": "If verifyCommand exits non-zero, automatically restore the pre-patch content on that host after verifying no external modification occurred (default true)" },
                        "rollbackOnVerifyTimeout": { "type": "boolean", "description": "Whether to auto-rollback if verifyCommand times out or has unknown outcome (default false; marks verify_outcome_unknown for manual review)" },
                        "timeoutSecs": { "type": "integer", "minimum": 1, "maximum": 300, "description": "Timeout per host for verifyCommand (default 30)" }
                    }
                }),
            },
            McpToolSpec {
                name: "start_port_forward".into(),
                description: "Start a saved SSH port forwarding rule by ruleId (requires UI confirmation).".into(),
                scope: "pf:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["ruleId"],
                    "properties": { "ruleId": { "type": "string" } }
                }),
            },
            McpToolSpec {
                name: "stop_port_forward".into(),
                description: "Stop an active SSH port forwarding rule by ruleId (requires UI confirmation).".into(),
                scope: "pf:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["ruleId"],
                    "properties": { "ruleId": { "type": "string" } }
                }),
            },
            McpToolSpec {
                name: "tmux_list_sessions".into(),
                description: "Discover remote tmux sessions, windows, panes, and attached clients on a saved host (read-only over SSH exec; never touches private sessions).".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string" },
                        "sessionId": { "type": "string", "description": "Optional active SSH sessionId to resolve host & reuse transport" },
                        "socketName": { "type": "string", "description": "Optional tmux -L socket name" },
                        "onDemandConnect": { "type": "boolean", "description": "Connect on demand if no active SSH session exists (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "tmux_capture_pane".into(),
                description: "Capture recent output lines from a remote tmux pane (read-only over SSH exec; automatically redacted for secrets).".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["target"],
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string" },
                        "sessionId": { "type": "string" },
                        "target": { "type": "string", "description": "Validated tmux target (e.g. '%0' or 'deploy:0.1')" },
                        "lines": { "type": "integer", "minimum": 1, "maximum": 2000, "description": "Number of scrollback lines to capture (default 200)" },
                        "socketName": { "type": "string" },
                        "onDemandConnect": { "type": "boolean" }
                    }
                }),
            },
            McpToolSpec {
                name: "tmux_send_keys".into(),
                description: "Send literal keys (and optional Enter) to a remote tmux pane. Unconditionally denied on StrictReadonly hosts and requires high-priority interactive UI approval.".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["target", "keys"],
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string" },
                        "sessionId": { "type": "string" },
                        "target": { "type": "string", "description": "Validated tmux target (e.g. '%0' or 'deploy:0.1')" },
                        "keys": { "type": "string", "description": "Literal text/command to send via tmux send-keys -l" },
                        "enter": { "type": "boolean", "description": "Send Enter after literal keys (default true)" },
                        "socketName": { "type": "string" }
                    }
                }),
            },
        ];

        if expose_config {
            tools.push(McpToolSpec {
                name: "export_config".into(),
                description: "Export sanitized plaintext configuration bundle (never exports secrets via MCP; requires UI confirmation).".into(),
                scope: "config:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["destPath"],
                    "properties": { "destPath": { "type": "string" } }
                }),
            });
            tools.push(McpToolSpec {
                name: "import_config".into(),
                description: "Import a plaintext .flip configuration bundle using merge strategy (requires UI confirmation).".into(),
                scope: "config:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["bundlePath"],
                    "properties": { "bundlePath": { "type": "string" } }
                }),
            });
        }

        tools
    }

    pub fn resource_catalog(&self) -> Vec<McpResourceSpec> {
        vec![
            McpResourceSpec {
                uri: "flip://hosts".into(),
                name: "Saved SSH Hosts".into(),
                description: "Sanitized list of saved hosts with groupName and groupPath (no passwords or keys).".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://groups".into(),
                name: "Host Groups".into(),
                description: "Hierarchical host group tree with full paths and member counts.".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://sessions".into(),
                name: "Active Terminal Sessions".into(),
                description: "Currently running local and SSH terminal sessions.".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://sftp".into(),
                name: "Active SFTP Sessions".into(),
                description: "Currently open SFTP sessions (sftpId, hostId, label, cwd).".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://port-forwards".into(),
                name: "Port Forwarding Rules".into(),
                description: "Saved SSH port forwarding rules merged with live runtime status.".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://history/all".into(),
                name: "Recent Command History".into(),
                description: "Recent FTS5 command history (secret commands excluded). Use flip://history/{hostId} for a specific host.".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://knowledge/{hostId}".into(),
                name: "Structured Host Ops Knowledge".into(),
                description: "Group-inherited structured operational knowledge (services, log paths, runbooks, guardrails) for a saved host. Requires dedicated 'knowledge:read' scope.".into(),
                mime_type: "application/json".into(),
            },
        ]
    }

    pub fn prompt_catalog(&self) -> Vec<McpPromptSpec> {
        vec![
            McpPromptSpec {
                name: "safe_edit_service_config".into(),
                description: "Safely inspect, patch (with automatic .bak backup & Diff approval), validate (e.g. nginx -t), and reload a remote service config via flip MCP.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "host".into(),
                        description: "Target host label or hostId (e.g. 'gateway')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Optional host group name or path (e.g. 'ts')".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "config_path".into(),
                        description: "Remote configuration file path (e.g. '/etc/nginx/nginx.conf')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "service_name".into(),
                        description: "Optional service name (e.g. 'nginx', 'redis', 'haproxy')".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "goal".into(),
                        description: "Desired optimization or change goal".into(),
                        required: true,
                    },
                ],
            },
            McpPromptSpec {
                name: "diagnose_host_health".into(),
                description: "Read-only Linux/macOS host health check (CPU, memory, disk, load, failed services, recent logs) displayed live in flip.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "host".into(),
                        description: "Target host label or hostId".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Optional host group name or path".into(),
                        required: false,
                    },
                ],
            },
            McpPromptSpec {
                name: "multi_host_cluster_check".into(),
                description: "Open all hosts in a flip group (e.g. 'ts/es') side-by-side in a split-pane tab and run read-only cluster comparison checks.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Target group name or path (e.g. 'ts/es')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "check_command".into(),
                        description: "Optional read-only command to inspect on each host (default: uptime, disk & memory)".into(),
                        required: false,
                    },
                ],
            },
            McpPromptSpec {
                name: "live_terminal_demo".into(),
                description: "Bring flip to the foreground, open/focus the target host, and narrate + run commands step by step for the user to watch live.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "host".into(),
                        description: "Target host label or hostId".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Optional host group name or path".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "task".into(),
                        description: "What to demonstrate live on the host".into(),
                        required: true,
                    },
                ],
            },
            McpPromptSpec {
                name: "cluster_rolling_config_update".into(),
                description: "Safely roll out a configuration edit across an entire flip host group with canary SFTP patching, automatic .bak backups, syntax verification + auto-rollback, and rolling service reload.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Target group name or path (e.g. 'ts' or 'ts/es')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "config_path".into(),
                        description: "Remote configuration file path (e.g. '/etc/nginx/nginx.conf')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "verify_command".into(),
                        description: "Optional validation command after patch (e.g. 'nginx -t')".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "reload_command".into(),
                        description: "Optional rolling reload command (e.g. 'nginx -s reload')".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "goal".into(),
                        description: "Desired configuration change across the cluster".into(),
                        required: true,
                    },
                ],
            },
        ]
    }

    pub fn render_prompt(
        &self,
        name: &str,
        args: &serde_json::Value,
    ) -> Result<McpPromptRendered, (&'static str, String)> {
        let arg = |k: &str| -> String {
            args.get(k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("")
                .to_string()
        };
        match name {
            "safe_edit_service_config" => {
                let host = arg("host");
                let group = arg("group");
                let config_path = arg("config_path");
                let service = arg("service_name");
                let goal = arg("goal");
                if host.is_empty() || config_path.is_empty() || goal.is_empty() {
                    return Err((
                        "INVALID_ARGUMENT",
                        "safe_edit_service_config requires arguments: host, config_path, goal"
                            .into(),
                    ));
                }
                let host_ref = if group.is_empty() {
                    format!("host '{host}'")
                } else {
                    format!("host '{group}/{host}'")
                };
                let svc_hint = if service.is_empty() {
                    "the target service".to_string()
                } else {
                    format!("service '{service}'")
                };
                Ok(McpPromptRendered {
                    description: format!(
                        "Safe config edit workflow for {config_path} on {host_ref}"
                    ),
                    user_message: format!(
                        "Safely update `{config_path}` on {host_ref} ({svc_hint}) with goal: {goal}.\n\n\
                         Follow this exact flip MCP workflow:\n\
                         1. Locate the exact host with `list_hosts` / `get_host` (passing `group` if provided so there is zero ambiguity).\n\
                         2. Open SFTP with `open_sftp` and read `{config_path}` (and any included sub-configs if relevant) via `sftp_read_file`.\n\
                         3. Summarize the current config issues and proposed changes clearly before editing.\n\
                         4. Apply minimal, targeted edits with `sftp_patch_file(..., backup: true)` so the user reviews an exact colored Diff card and flip automatically writes a `.bak.<timestamp>` rollback file.\n\
                         5. Connect/focus the host in flip with `connect_host(..., bringToFront: true)` and validate config syntax FIRST (e.g. `nginx -t` for nginx) via `run_command(..., bringToFront: true)`.\n\
                         6. ONLY if validation exits with code 0, reload {svc_hint} gracefully (never blind restart without validation). If validation fails, report the error and offer rollback from `backupPath`."
                    ),
                })
            }
            "diagnose_host_health" => {
                let host = arg("host");
                let group = arg("group");
                if host.is_empty() {
                    return Err((
                        "INVALID_ARGUMENT",
                        "diagnose_host_health requires argument: host".into(),
                    ));
                }
                let host_ref = if group.is_empty() {
                    format!("host '{host}'")
                } else {
                    format!("host '{group}/{host}'")
                };
                Ok(McpPromptRendered {
                    description: format!("Read-only health inspection for {host_ref}"),
                    user_message: format!(
                        "Run a read-only health diagnosis on {host_ref} using flip MCP:\n\
                         1. Resolve the host (`get_host`) and connect/focus it in flip (`connect_host`, `bringToFront: true`).\n\
                         2. Collect live metrics via `get_host_stats`.\n\
                         3. Run bounded read-only checks (`uptime`, `df -h`, `free -h`, top CPU/memory processes, and failed systemd units / recent error logs if applicable) — do NOT mutate system state or restart services.\n\
                         4. Present a concise Chinese summary table highlighting bottlenecks, anomalies, and safe next actions."
                    ),
                })
            }
            "multi_host_cluster_check" => {
                let group = arg("group");
                let cmd = arg("check_command");
                if group.is_empty() {
                    return Err((
                        "INVALID_ARGUMENT",
                        "multi_host_cluster_check requires argument: group".into(),
                    ));
                }
                let inspect = if cmd.is_empty() {
                    "uptime && free -h && df -h /".to_string()
                } else {
                    cmd
                };
                Ok(McpPromptRendered {
                    description: format!("Multi-host split-pane inspection for group '{group}'"),
                    user_message: format!(
                        "Inspect all hosts in flip group '{group}' side-by-side:\n\
                         1. Call `open_group_split(group: \"{group}\", direction: \"grid\", bringToFront: true)` so all cluster nodes connect concurrently and tile into split-pane tab(s) in flip.\n\
                         2. Call `get_group_stats(group: \"{group}\")` to collect live CPU, load, memory, and disk utilization across the whole group.\n\
                         3. Call `broadcast_command(group: \"{group}\", command: \"{inspect}\", strategy: \"parallel\")` to run the read-only check concurrently and inspect `outputGroups` / `outliers`.\n\
                         4. Present a clean per-host comparison table highlighting outliers or unhealthy nodes."
                    ),
                })
            }
            "cluster_rolling_config_update" => {
                let group = arg("group");
                let config_path = arg("config_path");
                let verify_cmd = arg("verify_command");
                let reload_cmd = arg("reload_command");
                let goal = arg("goal");
                if group.is_empty() || config_path.is_empty() || goal.is_empty() {
                    return Err((
                        "INVALID_ARGUMENT",
                        "cluster_rolling_config_update requires arguments: group, config_path, goal"
                            .into(),
                    ));
                }
                let verify_step = if verify_cmd.is_empty() {
                    "include `verifyCommand` if the service provides a syntax check (with `rollbackOnVerifyFail: true`)".to_string()
                } else {
                    format!(
                        "pass `verifyCommand: \"{verify_cmd}\"` and `rollbackOnVerifyFail: true`"
                    )
                };
                let reload_step = if reload_cmd.is_empty() {
                    "If reload is needed, run it with `broadcast_command(group, command, strategy: \"serial\", failFast: true)` so nodes roll cleanly one by one.".to_string()
                } else {
                    format!(
                        "Roll out reload with `broadcast_command(group: \"{group}\", command: \"{reload_cmd}\", strategy: \"serial\", failFast: true)`."
                    )
                };
                Ok(McpPromptRendered {
                    description: format!(
                        "Canary rolling config update for '{config_path}' on group '{group}'"
                    ),
                    user_message: format!(
                        "Safely roll out '{goal}' on '{config_path}' across flip group '{group}':\n\
                         1. Call `open_group_split(group: \"{group}\", direction: \"grid\", bringToFront: true)` so all target nodes are connected and visible side-by-side.\n\
                         2. Inspect '{config_path}' on a sample host (via `open_sftp` + `sftp_read_file`) to confirm exact anchor lines.\n\
                         3. Call `broadcast_sftp_patch(group: \"{group}\", remotePath: \"{config_path}\", strategy: \"canary\", backup: true, failFast: true, ...)` and {verify_step}.\n\
                         4. {reload_step}\n\
                         5. Summarize per-host patch status, backup paths, and post-reload verification."
                    ),
                })
            }
            "live_terminal_demo" => {
                let host = arg("host");
                let group = arg("group");
                let task = arg("task");
                if host.is_empty() || task.is_empty() {
                    return Err((
                        "INVALID_ARGUMENT",
                        "live_terminal_demo requires arguments: host, task".into(),
                    ));
                }
                let host_ref = if group.is_empty() {
                    format!("host '{host}'")
                } else {
                    format!("host '{group}/{host}'")
                };
                Ok(McpPromptRendered {
                    description: format!("Foreground live terminal demonstration on {host_ref}"),
                    user_message: format!(
                        "Demonstrate '{task}' live inside flip on {host_ref}:\n\
                         1. Call `connect_host` (with `group` if specified, `bringToFront: true`, `waitReadySecs: 15`) so flip comes to front with an MCP-badged tab ready to watch.\n\
                         2. Before each step, briefly explain what the command checks or does.\n\
                         3. Execute concise, transparent commands with `run_command(..., bringToFront: true)` so the user sees every command and output live in flip.\n\
                         4. Summarize the final verified result clearly."
                    ),
                })
            }
            other => Err(("NOT_FOUND", format!("unknown MCP prompt '{other}'"))),
        }
    }
}
