//! Usage, reliability, policy and replay facts collected during a run.

use std::collections::HashMap;

use akmon_core::{
    AuditEvent, Permission, PolicyVerdict, ReplayHashInputs, RunReliabilityMetrics,
    build_replay_metadata, estimate_cost_usd_with_rows,
};
use akmon_journal::{ObjectStore, SessionGraph};
use akmon_models::{CompletionConfig, Message, MessageRole, ModelError};
use akmon_tools::ToolOutput;
use serde_json::{Value, json};

use super::{AgentSession, PolicyDecisionSummary, ToolCallResult};

pub(super) fn model_error_is_timeout(error: &ModelError) -> bool {
    match error {
        ModelError::FirstTokenTimeout => true,
        ModelError::StreamInterrupted { message } => {
            let lower = message.to_ascii_lowercase();
            lower.contains("timed out") || lower.contains("timeout")
        }
        _ => false,
    }
}

pub(super) fn percentile_95(samples: &[u64]) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let rank = (n.saturating_mul(95).saturating_add(99)) / 100;
    let idx = rank.saturating_sub(1).min(n.saturating_sub(1));
    sorted.get(idx).copied()
}

pub(super) fn summarize_policy_decisions(audit: &[AuditEvent]) -> PolicyDecisionSummary {
    let mut allow = 0_u64;
    let mut deny = 0_u64;
    let mut prompted = 0_u64;
    let mut samples = Vec::new();
    for event in audit {
        if let AuditEvent::PolicyEvaluation {
            permission,
            verdict,
            reason,
            ..
        } = event
        {
            match verdict {
                PolicyVerdict::Allow => allow = allow.saturating_add(1),
                PolicyVerdict::Deny => deny = deny.saturating_add(1),
            }
            let lowered = reason.to_ascii_lowercase();
            if lowered.contains("user approved") || lowered.contains("user denied") {
                prompted = prompted.saturating_add(1);
            }
            if samples.len() < 20 {
                let permission_kind = match permission {
                    Permission::ReadFile { .. } => "read_file",
                    Permission::ListDirectory { .. } => "list_directory",
                    Permission::WriteFile { .. } => "write_file",
                    Permission::ExecuteCommand { .. } => "execute_command",
                    Permission::NetworkFetch { .. } => "network_fetch",
                };
                let verdict_text = match verdict {
                    PolicyVerdict::Allow => "allow",
                    PolicyVerdict::Deny => "deny",
                };
                samples.push(format!("{verdict_text}:{permission_kind}:{reason}"));
            }
        }
    }
    PolicyDecisionSummary {
        allow,
        deny,
        prompted,
        decision_samples: samples,
    }
}

pub(super) fn tool_output_is_timeout(output: &ToolOutput) -> bool {
    if let ToolOutput::Error { message, .. } = output {
        let lower = message.to_ascii_lowercase();
        return lower.contains("timed out") || lower.contains("timeout");
    }
    false
}

impl<S, G> AgentSession<S, G>
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    pub(super) fn capture_prompt_assembly_hash_if_absent(
        &mut self,
        messages: &[Message],
        completion_config: &CompletionConfig,
    ) {
        if self.prompt_assembly_fingerprint.is_some() {
            return;
        }
        let mut role_counts: HashMap<&'static str, u64> = HashMap::new();
        for m in messages {
            let key = match m.role {
                MessageRole::System => "system",
                MessageRole::User => "user",
                MessageRole::Assistant => "assistant",
                MessageRole::Tool => "tool",
            };
            let entry = role_counts.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        let mut tool_names = completion_config
            .tools
            .iter()
            .map(|d| d.name.clone())
            .collect::<Vec<_>>();
        tool_names.sort();
        let fingerprint = json!({
            "message_count": messages.len(),
            "role_counts": role_counts,
            "message_char_lengths": messages.iter().map(|m| m.content.chars().count()).collect::<Vec<usize>>(),
            "tool_names": tool_names,
            "max_tokens": completion_config.max_tokens,
            "temperature": completion_config.temperature,
            "first_token_deadline_ms": completion_config.first_token_deadline_ms,
            "stream": completion_config.stream,
            "has_fallback_model": completion_config.fallback_model.is_some(),
        });
        self.prompt_assembly_fingerprint = Some(fingerprint);
        self.refresh_replay_metadata();
    }

    pub(super) fn refresh_replay_metadata(&mut self) {
        let mut policy_value = match serde_json::to_value(self.policy.mode()) {
            Ok(v) => v,
            Err(e) => json!({ "serialization_error": e.to_string() }),
        };
        if let Some(approval) = self.policy.asks() {
            policy_value = json!({
                "rules": policy_value,
                "asks_except": { "reads": approval.reads, "fetches": approval.fetches },
            });
        }
        // Intentionally hashes only non-secret runtime knobs. Provider credentials and tokens
        // are excluded from replay metadata by design.
        let config_value = json!({
            "max_iterations": self.config.max_iterations,
            "confirmation_timeout_secs": self.config.confirmation_timeout_secs,
            "auto_commit": self.config.auto_commit,
            "max_completion_tokens": self.config.max_completion_tokens,
            "subagent_style": self.config.subagent_style,
            "max_budget_usd": self.config.max_budget_usd,
            "fallback_model": self.config.fallback_model,
            "model_estimates": self.config.model_estimates,
            "plan_mode": self.plan_mode,
        });
        let mut tool_registry = self
            .tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name(),
                    "description": t.description(),
                    "required_permissions": t.required_permissions(),
                    "parameters_schema": t.parameters_schema(),
                })
            })
            .collect::<Vec<Value>>();
        tool_registry.sort_by(|a, b| {
            let an = a
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let bn = b
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            an.cmp(&bn)
        });
        let inputs = ReplayHashInputs {
            policy: policy_value,
            config: config_value,
            tool_registry: Value::Array(tool_registry),
            prompt_assembly: self.prompt_assembly_fingerprint.clone(),
        };
        let session_id = self.config.session_id.to_string();
        match build_replay_metadata(
            self.provider.name(),
            self.provider.completion_model_id(),
            session_id.as_str(),
            &inputs,
        ) {
            Ok(m) => {
                self.replay_metadata = Some(m);
            }
            Err(e) => {
                tracing::warn!("failed to build replay metadata: {e}");
                self.replay_metadata = None;
            }
        }
    }

    pub(super) fn accumulate_usage_cost(
        &mut self,
        input_tokens: u32,
        output_tokens: u32,
        cache_read_tokens: u32,
    ) {
        if self.config.max_budget_usd.is_none() {
            return;
        }
        let free = self.provider.name().eq_ignore_ascii_case("ollama");
        let openrouter = self.provider.name() == "OpenRouter";
        let est = estimate_cost_usd_with_rows(
            u64::from(input_tokens),
            u64::from(output_tokens),
            u64::from(cache_read_tokens),
            self.provider.completion_model_id(),
            openrouter,
            free,
            &self.config.model_estimates,
        );
        if let Some(d) = est {
            self.total_cost_usd += d;
            if let Some(max) = self.config.max_budget_usd
                && self.total_cost_usd >= max
            {
                self.budget_stop_before_next_iteration = true;
            }
        }
    }

    pub(super) fn record_retry_attempt(&mut self) {
        self.reliability_metrics.retries_total =
            self.reliability_metrics.retries_total.saturating_add(1);
    }

    pub(super) fn record_timeout_if_model_error(&mut self, err: &ModelError) {
        if model_error_is_timeout(err) {
            self.reliability_metrics.timeouts_total =
                self.reliability_metrics.timeouts_total.saturating_add(1);
        }
    }

    pub(super) fn reliability_metrics_snapshot(&self) -> RunReliabilityMetrics {
        let mut snapshot = self.reliability_metrics.clone();
        snapshot.tool_latency_ms_p95 = percentile_95(&self.tool_latency_samples_ms);
        snapshot
    }

    pub(super) fn record_tool_completion_metrics(&mut self, result: &ToolCallResult) {
        self.reliability_metrics.tool_calls_total =
            self.reliability_metrics.tool_calls_total.saturating_add(1);
        if result.success {
            self.reliability_metrics.tool_calls_success = self
                .reliability_metrics
                .tool_calls_success
                .saturating_add(1);
        } else {
            self.reliability_metrics.tool_calls_failure = self
                .reliability_metrics
                .tool_calls_failure
                .saturating_add(1);
        }
        self.reliability_metrics.tool_latency_ms_total = self
            .reliability_metrics
            .tool_latency_ms_total
            .saturating_add(result.latency_ms);
        self.tool_latency_samples_ms.push(result.latency_ms);

        let total = self.reliability_metrics.tool_calls_total;
        self.reliability_metrics.tool_latency_ms_avg = if total == 0 {
            0
        } else {
            self.reliability_metrics.tool_latency_ms_total / total
        };
        self.reliability_metrics.tool_latency_ms_p95 = None;

        if matches!(&result.output, ToolOutput::Error { .. })
            && tool_output_is_timeout(&result.output)
        {
            self.reliability_metrics.timeouts_total =
                self.reliability_metrics.timeouts_total.saturating_add(1);
        }
    }

    pub(super) fn record_policy_denial(&mut self) {
        self.reliability_metrics.policy_denials_total = self
            .reliability_metrics
            .policy_denials_total
            .saturating_add(1);
    }
}
