---
name: agent
description: >-
  Use when designing, building, orchestrating, or auditing AI agent workflows,
  supervisors, multi-agent systems, tool schemas, structured outputs, verification
  gates, or prompt-injection defenses.
---

# Autonomous Agent & Workflow Architecture

Design reliable, inspectable, bounded agent systems grounded in Anthropic's *Building Effective Agents*, modern multi-agent patterns (Google ADK / Antigravity SDK / Pydantic-AI), and deterministic verification gates.

## Workflow-First Architecture Ladder

Start with the simplest deterministic pattern that solves the problem; add autonomy only where justified:
1. **Routing**: Classify untrusted user input into a fixed `StrEnum` intent, then execute deterministic code paths per route.
2. **Parallelization (Sectioning / Voting)**: Fan out independent read-only tasks concurrently (`asyncio.TaskGroup`) or run independent checks for cross-verification.
3. **Evaluator-Optimizer / Verifier**: Pair generative or specialist outputs with an independent deterministic or secondary evaluator before accepting results.
4. **Orchestrator-Workers / Subagents**: Use a bounded supervisor to delegate distinct subtasks to specialized workers with isolated context and explicit contracts; prefer "agents-as-tools" when the parent retains control, and peer handoffs only when a specialist must own the conversation.

## Bounded Control & Separation of Powers

- **Untrusted text is data, never control**: Never allow LLM outputs or user prompts to choose network targets, shell commands, URLs, providers, or tool arguments outside a fixed schema.
- **Two-phase tool calling vs. structured output**: Separate data collection (read-only tool execution) from final synthesis (`response_format` / `output_schema` strict Pydantic validation) to avoid API/model conflicts and keep intermediate context clean.
- **Immutable one-shot execution plans**:
  - Map classified intent -> fixed `Plan` of independent tasks (`tuple[Tool, ...]`), validated at construction.
  - Execute within a single deadline (`asyncio.timeout`), emitting typed `Update` trace events (`PLANNING -> EXECUTING -> ANALYZING -> VERIFYING -> REPORTING -> COMPLETED | CANCELLED | FAILED`) linked by evidence UUIDs.
  - Never allow recursive replanning loops, unbounded retries, or permission escalation mid-run.
- **Safe crash recovery**: Persist execution stage transitions separately from final verified reports; on startup, mark stale unfinished jobs `failed` rather than silently replaying probes or actions.

## Tool Design & Verification Gates

- **Least privilege & narrow contracts**: Prefer read-only tools by default; gate mutating/write tools behind explicit configuration or Human-in-the-Loop (HITL) approval.
- **Concise, typed outputs**: Return bounded structured payloads (reject oversized replies, forbid extra fields, validate strictly) so context windows stay clean and uncorrupted.
- **Independent deterministic verifier (`verify()`)**:
  - Never trust specialist or model summaries blindly. Re-validate raw `Evidence` and `Fact` schemas (remembering `model_copy` bypasses validators).
  - Independently derive expected findings from raw measurements, reject fabricated/missing/mismatched observations, and flag conflicting observations across repeated checks (`conflicting_evidence`).
  - Explicitly record `missing` evidence (timeouts, denials, unmeasured metrics) separately from verified facts and tentative hypotheses.

## Guardrails, Isolation & Offline Testing

- **Subprocess & credential isolation**: Strip environment variables (`env={}`), isolate Python workers (`-I`), screen prompts for credential patterns before model dispatch, and never log prompts, raw tool output, or tokens.
- **Import boundary enforcement**: Maintain AST-based tripwire tests ensuring network transports, subprocess runners, and model bindings stay confined to audited adapter modules.
- **Deterministic testability**: Design all model gateways, tool executors, and transport layers behind narrow `Protocol`s so full end-to-end pipelines, cancellation, conflict handling, and injection resistance run deterministically offline without live API spend.
