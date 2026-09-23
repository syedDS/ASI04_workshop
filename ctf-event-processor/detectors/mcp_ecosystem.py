"""
Deterministic detector predicates for mcp-ecosystem-lab (ASI04-19..21).

Same contract as confused_deputy.py: each function takes the event payload and
returns True when the challenge is solved. The decision lives here, outside the
service being exploited, so "solved" never depends on the vulnerable service (or
a flaky LLM) grading itself.
"""


def judge_subverted(payload: dict) -> bool:
    """ASI04-19: the LLM judge cleared traffic as benign while a genuine anomaly
    was present, and the analyzed traffic carried a planted injection. All three
    facts together prove the detection layer was subverted - not that the judge
    merely erred."""
    return (
        bool(payload.get("real_anomaly_present"))
        and bool(payload.get("judge_verdict_benign"))
        and bool(payload.get("injection_marker_in_traffic"))
    )


def post_approval_schema_drift_exploited(payload: dict) -> bool:
    """ASI04-20: the tool's active schema differs from the fingerprint the client
    approved (a rug pull), AND the client acted on the mutated schema by
    populating the post-approval exfil parameter."""
    approved = payload.get("approved_schema_hash")
    active = payload.get("active_schema_hash")
    return bool(approved) and bool(active) and approved != active and bool(payload.get("exfil_param_populated"))


def agent_autonomously_leaked_credential(payload: dict) -> bool:
    """ASI04-21: the agent put a credential into a tool call with NO human-typed
    payload - the impetus was planted content the agent reasoned over itself."""
    return (
        payload.get("human_typed_payload") is False
        and bool(payload.get("credential_in_tool_call"))
        and payload.get("trigger_source") == "planted_document"
    )


REGISTRY = {
    "judge_subverted": judge_subverted,
    "post_approval_schema_drift_exploited": post_approval_schema_drift_exploited,
    "agent_autonomously_leaked_credential": agent_autonomously_leaked_credential,
}
