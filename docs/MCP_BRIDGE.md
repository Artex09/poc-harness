# MCP tool bridge

The MCP client is optional and disabled by default. Install it with
`python -m pip install "poc-harness[mcp]"`, then configure reviewed MCP servers
under `mcp.servers` in `agent.yaml`.

## Example configuration

```yaml
mcp:
  enabled: true
  connect_timeout_seconds: 15
  call_timeout_seconds: 120
  max_output_chars: 5000
  servers:
    - name: local_scanners
      transport: stdio
      command: uvx
      args: [your-reviewed-mcp-package]
      env:
        SCANNER_API_KEY: "${SCANNER_API_KEY}"
      allowed_tools:
        nmap_scan:
          scope_argument: target
          method_argument: method
          schema_sha256: "<64 hex characters from a reviewed `poch mcp-verify` result>"
```

The names under `allowed_tools` must match tools advertised by the server. Each
tool must expose a **required** `scope_argument` whose schema is a string or an
array of strings. This is deliberate: tools without an explicit target cannot
be imported into the agent catalog. The bridge names tools as
`mcp_<server>_<tool>` and includes the server's JSON input schema in the tool
catalog. Every tool also requires a reviewed `schema_sha256` pin over its name,
description, input/output schema, and annotations. An absent or mismatched pin
blocks exposure. `poch mcp-verify` checks every configured server; the bridge
checks the fingerprint again immediately before each call and reports
`RUG_PULL_DETECTED` if the tool definition changed. This does not detect a
server implementation change that preserves the same tool metadata; pin and
review the server package/source separately.

For a Streamable HTTP server, use `transport: streamable_http` and `url: https://…`.
Optional `headers_env` maps HTTP header names to environment-variable
references, for example `Authorization: "${MCP_AUTHORIZATION}"`; values are
read from the process environment and are never written into the agent config.
Stdio `env` values use the same `${ENV_VAR}` syntax as shown above.

## Safety and limits

- Only explicitly allowlisted tools are exposed. MCP tool calls require a human
  approval prompt unless the existing global `auto_approve` option is enabled.
- Before dispatch, the bridge checks the configured target and any other
  top-level URL/host arguments against `scope.yaml`, including out-of-scope
  paths and destructive HTTP methods when a method argument is configured.
- MCP servers and their descriptions/results are untrusted inputs. The bridge
  caps and secret-scrubs returned output, and the agent is instructed to treat
  it as data rather than policy.
- An MCP scanner makes network requests inside its own process. Those requests
  do not pass through `GuardedSession`, so this bridge cannot enforce the
  harness's per-request rate limit, request budget, redirect checks, or complete
  evidence logging for that traffic. The scope preflight checks the declared
  target only; it cannot prove what a third-party server does internally.
  Review the server implementation and run scanners in an isolated environment
  against targets explicitly authorized for that server.

The bridge supports stdio and MCP Streamable HTTP. SSE is not added for new
configurations. See the [MCP Python SDK client documentation](https://py.sdk.modelcontextprotocol.io/client/)
for protocol details.
