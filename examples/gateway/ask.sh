#!/bin/sh
# usage: sh ask.sh KEY MODEL : asks a model API through the gateway, and prints the answer and its status
curl -sS "http://127.0.0.1:${PORT:-8080}/v1/responses" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
  -d "{\"model\": \"$2\"}" -w '%{http_code}\n' | grep -v '^[[:space:]]*$\|^<'
