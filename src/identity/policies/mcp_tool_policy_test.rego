package mcp.authz

# Unit tests for mcp_tool_policy.rego. Run with:
#   opa test --v0-compatible -v src/identity/policies/
# The policy uses pre-1.0 Rego syntax, so these tests do too.

read_input := {
    "action": "tools/call",
    "tool_type": "read",
    "token": {"sub": "agent-01", "pop_valid": true, "scopes": ["agent:read"], "tenant_id": "tenant-a"},
}

write_input := {
    "action": "tools/call",
    "tool_type": "write",
    "target_tenant_id": "tenant-a",
    "token": {"sub": "agent-01", "pop_valid": true, "scopes": ["agent:read", "sec:admin"], "tenant_id": "tenant-a"},
}

test_read_allowed_with_agent_read_scope {
    allow with input as read_input
}

test_read_denied_without_agent_read_scope {
    not allow with input as json.patch(read_input, [{"op": "replace", "path": "/token/scopes", "value": ["reports:read"]}])
}

test_write_allowed_with_admin_scope_same_tenant {
    allow with input as write_input
}

test_write_denied_without_admin_scope {
    inp := json.patch(write_input, [{"op": "replace", "path": "/token/scopes", "value": ["agent:read"]}])
    not allow with input as inp
    violation_reason == "INSUFFICIENT_SCOPE_OR_TENANT_MISMATCH" with input as inp
}

test_write_denied_cross_tenant {
    inp := json.patch(write_input, [{"op": "replace", "path": "/target_tenant_id", "value": "tenant-b"}])
    not allow with input as inp
    violation_reason == "INSUFFICIENT_SCOPE_OR_TENANT_MISMATCH" with input as inp
}

test_write_denied_without_target_tenant {
    not allow with input as json.remove(write_input, ["target_tenant_id"])
}

test_denied_without_pop {
    inp := json.patch(read_input, [{"op": "replace", "path": "/token/pop_valid", "value": false}])
    not allow with input as inp
    violation_reason == "INVALID_POP_TOKEN" with input as inp
}

test_denied_with_empty_subject {
    not allow with input as json.patch(read_input, [{"op": "replace", "path": "/token/sub", "value": ""}])
}

test_denied_for_other_actions {
    inp := json.patch(read_input, [{"op": "replace", "path": "/action", "value": "resources/read"}])
    not allow with input as inp
    violation_reason == "UNAUTHORIZED_ACTION" with input as inp
}

test_denied_for_unknown_tool_type {
    not allow with input as json.patch(read_input, [{"op": "replace", "path": "/tool_type", "value": "admin"}])
}

test_default_deny_on_empty_input {
    not allow with input as {}
}
