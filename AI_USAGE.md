
# AI Usage

## Tools
- lookup_asset: Retrieves asset information using a hostname.
- search_runbooks: Searches security runbooks and returns relevant results.
- related_alerts: Finds alerts matching the same rule ID and agent within a time window.

## MCP Server
I used the MCP v2 API with `MCPServer` from `mcp.server` and registered the three tools using `@server.tool()`. I did not use FastMCP v1.

## Hostile Model Behavior
The model could repeatedly request tools without producing a final triage note. The agent limits the number of LLM calls using `max_steps`. If the limit is reached, it returns `needs_human` with the reason `step_limit`.
