#!/bin/sh
# usage: sh mcp.sh KEY list, or sh mcp.sh KEY call TOOL : asks the MCP server through the gateway, and prints the answer and its status
meta='"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": {"name": "example", "version": "1.0.0"}, "io.modelcontextprotocol/clientCapabilities": {}}'
[ "$2" = call ] && params="\"name\": \"$3\", \"arguments\": {}, $meta" || params=$meta
curl -sS "http://127.0.0.1:${PORT:-8080}/mcp" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2026-07-28' -H "Mcp-Method: tools/$2" ${3:+-H "Mcp-Name: $3"} \
  -d "{\"jsonrpc\": \"2.0\", \"id\": 1, \"method\": \"tools/$2\", \"params\": {$params}}" -w '\n%{http_code}\n' | grep -v '^[[:space:]]*$\|^<'
