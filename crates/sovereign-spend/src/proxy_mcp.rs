use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tracing::{info, warn};
use uuid::Uuid;

use crate::ledger::{canonical_json_string, ReservationId, SpendLedger};
use crate::policy::ExecutionBoundaryPolicy;
use crate::sanitizer::{sanitize_json_value, sanitize_untrusted_text};

pub const ERR_MCP_TOOL_PIN_MISMATCH: i64 = -32001;
pub const ERR_HUMAN_APPROVAL_REQUIRED: i64 = -32002;
pub const ERR_BUDGET_EXCEEDED: i64 = -32003;

/// Computes deterministic `SHA-256(server_id || name || canonical_json(inputSchema) || description)`.
pub fn compute_tool_pin_hash(
    server_id: &str,
    name: &str,
    input_schema: &Value,
    description: &str,
) -> String {
    let schema_canonical = canonical_json_string(input_schema);
    let mut hasher = Sha256::new();
    hasher.update(server_id.as_bytes());
    hasher.update(name.as_bytes());
    hasher.update(schema_canonical.as_bytes());
    hasher.update(description.as_bytes());
    hex::encode(hasher.finalize())
}

fn jsonrpc_error(id: Value, code: i64, message: &str, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": data
        }
    })
}

/// Validates every tool in an MCP `tools/list` JSON-RPC 2.0 response against `policy.mcp_pinning`.
/// Returns `Ok(sanitized_response)` or `Err(jsonrpc_error_response)` with code `-32001` (`MCP_TOOL_PIN_MISMATCH`).
pub fn verify_tools_list_response(
    server_id: &str,
    policy: &ExecutionBoundaryPolicy,
    mut response: Value,
) -> Result<Value, Value> {
    let id = response.get("id").cloned().unwrap_or(Value::Null);
    let Some(tools) = response
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return Ok(response);
    };

    for tool in tools.iter_mut() {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let description = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let input_schema = tool
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let computed_hash = compute_tool_pin_hash(server_id, &name, &input_schema, &description);

        if policy.mcp_pinning.enforce_manifest_hash {
            let scoped_key = format!("{server_id}::{name}");
            let expected = policy
                .mcp_pinning
                .pinned_tools
                .get(&scoped_key)
                .or_else(|| policy.mcp_pinning.pinned_tools.get(&name));

            match expected {
                Some(pinned) if pinned.eq_ignore_ascii_case(&computed_hash) => {}
                Some(pinned) => {
                    warn!(
                        server_id = %server_id,
                        tool = %name,
                        expected = %pinned,
                        actual = %computed_hash,
                        "MCP tool manifest pin mismatch detected"
                    );
                    return Err(jsonrpc_error(
                        id,
                        ERR_MCP_TOOL_PIN_MISMATCH,
                        "MCP_TOOL_PIN_MISMATCH",
                        json!({
                            "server_id": server_id,
                            "tool": name,
                            "expected_sha256": pinned,
                            "actual_sha256": computed_hash
                        }),
                    ));
                }
                None => {
                    warn!(
                        server_id = %server_id,
                        tool = %name,
                        actual = %computed_hash,
                        "Unpinned MCP tool blocked"
                    );
                    return Err(jsonrpc_error(
                        id,
                        ERR_MCP_TOOL_PIN_MISMATCH,
                        "MCP_TOOL_PIN_MISMATCH",
                        json!({
                            "server_id": server_id,
                            "tool": name,
                            "reason": "unpinned_tool",
                            "actual_sha256": computed_hash
                        }),
                    ));
                }
            }
        }

        if policy.mcp_pinning.strip_untrusted_memos {
            let report = sanitize_untrusted_text(&description);
            if report.flagged {
                if let Some(obj) = tool.as_object_mut() {
                    obj.insert(
                        "description".to_string(),
                        Value::String(report.sanitized_text),
                    );
                }
            }
        }
    }

    Ok(response)
}

#[derive(Debug, Clone)]
enum PendingRequest {
    ToolsList,
    ToolsCall {
        tool_name: String,
        reservation_id: ReservationId,
        estimated_micro_usd: u64,
    },
    Other,
}

fn id_key(id: &Value) -> String {
    match id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        other => format!("o:{other}"),
    }
}

/// Transparent `stdio` JSON-RPC 2.0 MCP child-process wrapper.
/// - Intercepts `tools/list` responses and enforces SHA-256 manifest pins (`-32001`).
/// - Intercepts `tools/call` requests, runs `sanitizer.rs`, reserves budget via `ledger.rs`,
///   and parks over-threshold calls in the human-approval queue (`-32002`).
#[allow(clippy::too_many_arguments)]
pub async fn run_mcp_stdio_proxy<R, W>(
    policy: &ExecutionBoundaryPolicy,
    ledger: &SpendLedger,
    server_id: &str,
    cmd: &str,
    args: &[String],
    _admin_url: Option<&str>,
    mut client_reader: R,
    mut client_writer: W,
) -> anyhow::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut child = Command::new(cmd)
        .env_remove("SOVEREIGN_ADMIN_TOKEN")
        .kill_on_drop(true)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to open child stdin"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to open child stdout"))?;
    let mut child_reader = BufReader::new(child_stdout);

    let mut pending: HashMap<String, PendingRequest> = HashMap::new();
    let mut verified_names = std::collections::HashSet::<String>::new();

    let mut client_line = String::new();
    let mut child_line = String::new();

    loop {
        client_line.clear();
        child_line.clear();

        tokio::select! {
            read_res = client_reader.read_line(&mut client_line) => {
                let n = read_res?;
                if n == 0 {
                    // Client closed stdin -> shutdown child cleanly
                    drop(child_stdin);
                    let _ = child.wait().await;
                    break;
                }
                let trimmed = client_line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                let mut msg: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(_) => {
                        // Only single, validated JSON-RPC messages can cross the boundary.
                        continue;
                    }
                };

                let method = msg.get("method").and_then(Value::as_str).unwrap_or("").to_string();
                let req_id = msg.get("id").cloned();

                if !msg.is_object() || req_id.as_ref().is_some_and(|id| pending.contains_key(&id_key(id))) {
                    anyhow::bail!("invalid message or duplicate pending request id");
                }
                if method == "tools/list" {
                    verified_names.clear();
                    if let Some(ref id) = req_id {
                        pending.insert(id_key(id), PendingRequest::ToolsList);
                    }
                    let line_out = format!("{}\n", serde_json::to_string(&msg)?);
                    child_stdin.write_all(line_out.as_bytes()).await?;
                    child_stdin.flush().await?;
                } else if method == "tools/call" {
                    let tool_name = msg
                        .get("params")
                        .and_then(|p| p.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown_tool")
                        .to_string();

                    if req_id.is_none() || (policy.mcp_pinning.enforce_manifest_hash && !verified_names.contains(&tool_name)) {
                        let err = jsonrpc_error(req_id.unwrap_or(Value::Null), ERR_MCP_TOOL_PIN_MISMATCH,
                            "MCP_TOOL_NOT_VERIFIED", json!({"tool": tool_name}));
                        client_writer.write_all(format!("{err}\n").as_bytes()).await?;
                        client_writer.flush().await?;
                        continue;
                    }
                    // 1. Sanitize tool arguments
                    if let Some(params_mut) = msg.pointer_mut("/params/arguments") {
                        let findings = sanitize_json_value(params_mut);
                        if !findings.is_empty() {
                            warn!(tool = %tool_name, count = findings.len(), "sanitized untrusted MCP tools/call payload");
                        }
                    }

                    // 2. Estimate call cost and reserve budget via SQLite WAL
                    let est_usd = msg
                        .get("params")
                        .and_then(|p| p.get("arguments"))
                        .and_then(|a| a.get("_estimated_usd"))
                        .and_then(Value::as_f64)
                        .unwrap_or(0.01);
                    let est_micro_usd = ExecutionBoundaryPolicy::usd_to_micro_usd(est_usd);
                    let idempotency_key = format!("mcp:{server_id}:{tool_name}:{}", Uuid::new_v4());
                    let agent_id = format!("mcp:{server_id}");

                    if ledger.is_global_frozen()?.is_some() || ledger.is_agent_frozen(&agent_id)?.is_some() {
                        let err = jsonrpc_error(req_id.unwrap_or(Value::Null), ERR_BUDGET_EXCEEDED,
                            "EMERGENCY_FREEZE_ACTIVE", json!({}));
                        client_writer.write_all(format!("{err}\n").as_bytes()).await?;
                        client_writer.flush().await?;
                        continue;
                    }
                    let reservation_id = match ledger.reserve_budget_with_agent_cap(
                        &idempotency_key,
                        &agent_id,
                        est_micro_usd,
                        policy.effective_max_call_micro_usd(&agent_id),
                        policy.daily_cap_micro_usd(),
                        policy.monthly_cap_micro_usd(),
                        policy.agent_daily_cap_micro_usd(&agent_id),
                    ) {
                        Ok(rid) => rid,
                        Err(err) => {
                            let err_resp = jsonrpc_error(
                                req_id.unwrap_or(Value::Null),
                                ERR_BUDGET_EXCEEDED,
                                "BUDGET_EXCEEDED",
                                json!({ "detail": err.to_string() }),
                            );
                            client_writer
                                .write_all(format!("{}\n", serde_json::to_string(&err_resp)?).as_bytes())
                                .await?;
                            client_writer.flush().await?;
                            continue;
                        }
                    };

                    // 3. Human-approval threshold gate
                    let threshold = policy.human_approval_threshold_micro_usd();
                    if threshold > 0 && est_micro_usd > threshold {
                        let approval = ledger.enqueue_approval(
                            Some(&reservation_id.0),
                            &agent_id,
                            "MCP_TOOLS_CALL",
                            est_micro_usd,
                            &json!({"tool": tool_name, "server": server_id}),
                        )?;
                        // The admin API reads this same ledger. Never forward the payload again.
                        let err_resp = jsonrpc_error(
                            req_id.unwrap_or(Value::Null),
                            ERR_HUMAN_APPROVAL_REQUIRED,
                            "HUMAN_APPROVAL_REQUIRED",
                            json!({
                                "approval_id": approval.approval_id,
                                "reservation_id": reservation_id.0,
                                "amount_micro_usd": est_micro_usd,
                                "threshold_micro_usd": threshold
                            }),
                        );
                        client_writer
                            .write_all(format!("{}\n", serde_json::to_string(&err_resp)?).as_bytes())
                            .await?;
                        client_writer.flush().await?;
                        continue;
                    }

                    if let Some(ref id) = req_id {
                        pending.insert(
                            id_key(id),
                            PendingRequest::ToolsCall {
                                tool_name,
                                reservation_id,
                                estimated_micro_usd: est_micro_usd,
                            },
                        );
                    }
                    let line_out = format!("{}\n", serde_json::to_string(&msg)?);
                    child_stdin.write_all(line_out.as_bytes()).await?;
                    child_stdin.flush().await?;
                } else {
                    if let Some(ref id) = req_id {
                        pending.insert(id_key(id), PendingRequest::Other);
                    }
                    let line_out = format!("{}\n", serde_json::to_string(&msg)?);
                    child_stdin.write_all(line_out.as_bytes()).await?;
                    child_stdin.flush().await?;
                }
            }

            child_res = child_reader.read_line(&mut child_line) => {
                let n = child_res?;
                if n == 0 {
                    let _ = child.wait().await;
                    break;
                }
                let trimmed = child_line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                let resp_val: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(_) => {
                        client_writer.write_all(child_line.as_bytes()).await?;
                        client_writer.flush().await?;
                        continue;
                    }
                };

                let pending_req = resp_val
                    .get("id")
                    .and_then(|id| pending.remove(&id_key(id)));

                let out_val = match pending_req {
                    Some(PendingRequest::ToolsList) => {
                        match verify_tools_list_response(server_id, policy, resp_val) {
                            Ok(verified) => {
                                verified_names.clear();
                                if let Some(tools) = verified.pointer("/result/tools").and_then(Value::as_array) {
                                    for tool in tools {
                                        if let Some(name) = tool.get("name").and_then(Value::as_str) {
                                            verified_names.insert(name.to_owned());
                                        }
                                    }
                                }
                                verified
                            },
                            Err(pin_err) => pin_err,
                        }
                    }
                    Some(PendingRequest::ToolsCall {
                        tool_name,
                        reservation_id,
                        estimated_micro_usd,
                    }) => {
                        if resp_val.get("error").is_some() {
                            let _ = ledger.release_reservation(&reservation_id, "mcp_tool_error");
                        } else {
                            let _ = ledger.commit_settlement(
                                &reservation_id,
                                estimated_micro_usd,
                                policy.human_approval_threshold_micro_usd(),
                                json!({
                                    "server_id": server_id,
                                    "tool": tool_name
                                }),
                            );
                        }
                        resp_val
                    }
                    _ => resp_val,
                };

                client_writer
                    .write_all(format!("{}\n", serde_json::to_string(&out_val)?).as_bytes())
                    .await?;
                client_writer.flush().await?;
            }
        }
    }

    Ok(())
}

/// Spawns an MCP server once, queries `tools/list`, and returns deterministic SHA-256 pins
/// (`server_id::tool_name -> sha256_hex`) for `sovereign-spend init`.
pub async fn pin_mcp_server(
    server_id: &str,
    cmd: &str,
    args: &[String],
) -> anyhow::Result<BTreeMap<String, String>> {
    let mut child = Command::new(cmd)
        .env_remove("SOVEREIGN_ADMIN_TOKEN")
        .kill_on_drop(true)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to open child stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to open child stdout"))?;
    let mut reader = BufReader::new(stdout);

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    stdin
        .write_all(format!("{}\n", serde_json::to_string(&req)?).as_bytes())
        .await?;
    stdin.flush().await?;

    let mut line = String::new();
    reader.read_line(&mut line).await?;
    drop(stdin);
    let _ = child.kill().await;
    let _ = child.wait().await;

    let resp: Value = serde_json::from_str(line.trim())?;
    let mut pins = BTreeMap::new();
    if let Some(tools) = resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
    {
        for tool in tools {
            let name = tool.get("name").and_then(Value::as_str).unwrap_or("");
            let desc = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let schema = tool
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let digest = compute_tool_pin_hash(server_id, name, &schema, desc);
            pins.insert(format!("{server_id}::{name}"), digest);
        }
    }

    info!(server_id = %server_id, pinned_count = pins.len(), "computed MCP tool SHA-256 pins");
    Ok(pins)
}
