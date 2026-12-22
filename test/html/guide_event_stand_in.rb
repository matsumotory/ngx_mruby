# The stand-ins of test/conf/conf.d/118-guide-event-stand-in.conf: the streams
# of an MCP server, of a Chat Completions API and of a Messages API. The
# answer has the pieces of the text of the request, split at each "|", so
# that the case chooses where a word is split. For the piece "^", the Messages
# API sends a delta of another type.
r = Nginx::Request.new
body = JSON.parse(r.body)

events =
  case r.headers_in["Host"]
  when "tools.example.com"
    # The first event has an id and empty data, as a server sends it to let a
    # client reconnect.
    ["id: 1\ndata:\n\n",
     "id: 2\ndata: #{JSON.generate({ "jsonrpc" => "2.0", "method" => "notifications/progress",
                                     "params" => { "progressToken" => body["id"], "progress" => 1 } })}\n\n",
     "id: 3\ndata: #{JSON.generate({ "jsonrpc" => "2.0", "id" => body["id"],
                                     "result" => { "content" => [{ "type" => "text", "text" => body["params"]["arguments"]["text"] }] } })}\n\n"]
  when "chat-api.example.com"
    deltas = body["messages"][0]["content"].split("|").map { |t| [{ "content" => t }, nil] }
    ([[{ "role" => "assistant", "content" => "" }, nil]] + deltas + [[{}, "stop"]]).map do |delta, reason|
      "data: #{JSON.generate({ "id" => "chatcmpl-1", "object" => "chat.completion.chunk", "created" => 1766361600,
                               "model" => body["model"],
                               "choices" => [{ "index" => 0, "delta" => delta, "finish_reason" => reason }] })}\n\n"
    end + ["data: [DONE]\n\n"]
  else
    citation = { "type" => "char_location", "cited_text" => "A source.", "document_index" => 0,
                 "document_title" => "Notes", "start_char_index" => 0, "end_char_index" => 9 }
    deltas = body["messages"][0]["content"].split("|").map do |t|
      delta = t == "^" ? { "type" => "citations_delta", "citation" => citation } : { "type" => "text_delta", "text" => t }
      { "type" => "content_block_delta", "index" => 0, "delta" => delta }
    end
    ([{ "type" => "message_start", "message" => { "id" => "msg_1", "type" => "message", "role" => "assistant",
                                                  "model" => body["model"], "content" => [], "stop_reason" => nil,
                                                  "usage" => { "input_tokens" => 25, "output_tokens" => 1 } } },
      { "type" => "content_block_start", "index" => 0, "content_block" => { "type" => "text", "text" => "" } }] +
     deltas +
     [{ "type" => "content_block_stop", "index" => 0 },
      { "type" => "message_delta", "delta" => { "stop_reason" => "end_turn", "stop_sequence" => nil },
        "usage" => { "output_tokens" => 12 } },
      { "type" => "message_stop" }]).map { |data| "event: #{data["type"]}\ndata: #{JSON.generate(data)}\n\n" }
  end

r.content_type = "text/event-stream"
events.each { |event| Nginx.rputs event }
