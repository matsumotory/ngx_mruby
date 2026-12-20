# Nginx::MCP: the parts of an MCP gateway for operators who run their own MCP
# service behind nginx (docs/guides/mcp-gateway.md). The operator's handlers
# call them:
#
# - Nginx::MCP::Request#check in an access handler compares the headers of a
#   request of MCP revision 2026-07-28 with its JSON-RPC body, and refuses an
#   unsupported protocol version;
# - Nginx::MCP::Limit and Nginx::MCP::Repeat count the calls of a principal in
#   a shared dictionary, and refuse them above a limit;
# - Nginx::MCP::Cache answers server/discover and tools/list from a shared
#   dictionary while an earlier answer of the service is fresh, and
#   Nginx::MCP.read_response, the code of a body reader, keeps such answers;
# - Nginx::MCP.log_variables assigns the method, the tool, the client and the
#   result to variables for access_log, in a log handler;
# - Nginx::MCP.unavailable answers a JSON-RPC error when the service is slow,
#   down or taken down.
#
# A method that refuses a request writes the answer (the status, a JSON-RPC
# error body, and the headers of the refusal) and returns false; the handler
# then does nothing more. The values of the arguments of a call are never
# kept or logged: Repeat keeps a SHA-256 of them.
class Nginx
  module MCP
    # The revision of MCP whose Streamable HTTP transport mirrors the JSON-RPC
    # body into the headers Mcp-Method and Mcp-Name.
    PROTOCOL_VERSION = '2026-07-28'.freeze

    # The JSON-RPC errors of JSON-RPC 2.0 and of MCP 2026-07-28.
    PARSE_ERROR = -32700
    INVALID_REQUEST = -32600
    HEADER_MISMATCH = -32020
    UNSUPPORTED_PROTOCOL_VERSION = -32022

    # The errors of these parts. JSON-RPC 2.0 reserves -32768 to -32000; MCP
    # 2026-07-28 keeps -32020 to -32099 of it for its own codes and asks that
    # other codes be allocated outside the range of JSON-RPC 2.0.
    LIMIT_EXCEEDED = -31001
    REPEATED_CALL = -31002
    SERVICE_UNAVAILABLE = -31003

    # The methods whose name or URI the client mirrors into Mcp-Name.
    NAMED_METHODS = %w[tools/call resources/read prompts/get].freeze

    # The longest value that log_variables assigns, in bytes.
    LOG_VALUE_MAX = 256

    # The keys of the values that the parts keep in Nginx::Request#store.
    STORE_REQUEST = 'nginx.mcp.request'.freeze
    STORE_ANSWERED = 'nginx.mcp.answered'.freeze
    STORE_RESULT = 'nginx.mcp.result'.freeze
    STORE_CACHE = 'nginx.mcp.cache'.freeze
    STORE_CACHE_STATE = 'nginx.mcp.cache_state'.freeze

    class << self
      # JSON of a value with the keys of every object sorted, so that equal
      # values give equal text.
      def canonical_json(value)
        case value
        when Hash
          '{' + value.keys.map(&:to_s).sort.map { |k| canonical_json(k) + ':' + canonical_json(value[k]) }.join(',') + '}'
        when Array
          '[' + value.map { |v| canonical_json(v) }.join(',') + ']'
        when Symbol
          canonical_json(value.to_s)
        else
          text = JSON.generate([value])
          text[1, text.size - 2]
        end
      end

      # The body of a JSON-RPC error. The id is left out when the request has
      # none that could be read.
      def error_body(id, code, message, data = nil)
        error = '{"code":' + code.to_s + ',"message":' + canonical_json(message.to_s)
        error += ',"data":' + canonical_json(data) unless data.nil?
        id_part = id.nil? ? '' : ',"id":' + canonical_json(id)
        '{"jsonrpc":"2.0"' + id_part + ',"error":' + error + '}}'
      end

      # Answers the request with status and a JSON-RPC error, with the
      # headers of the Hash headers, from a phase handler. Returns false.
      def answer(status, code, message, data = nil, headers = nil)
        req = Nginx::Request.new.store[STORE_REQUEST]
        reply(status, error_body(req && req.id, code, message, data), code.to_s, headers)
        false
      end

      # Answers the request with status and the JSON text body.
      def reply(status, body, result, headers = nil)
        r = Nginx::Request.new
        headers.each { |name, value| r.headers_out[name] = value.to_s } if headers
        r.content_type = 'application/json'
        r.store[STORE_ANSWERED] = true
        r.store[STORE_RESULT] = result
        Nginx.rputs body
        Nginx.return status
      end

      # Answers a JSON-RPC error with Retry-After when the service does not
      # answer: in the location of error_page 502 504 with status nil, which
      # takes the status of the error (504 when the service did not answer in
      # time, 502 when it could not be reached), or in a handler that refuses
      # calls with 503. Returns false.
      def unavailable(status = nil, retry_after = 5)
        status = Nginx::Var.new.status.to_i if status.nil?
        status = 503 if status < 500
        Request.current rescue nil
        message = case status
                  when 504 then 'The MCP service did not answer in time'
                  when 502 then 'The MCP service cannot be reached'
                  else 'The MCP service is not available'
                  end
        answer(status, SERVICE_UNAVAILABLE, message, nil, { 'Retry-After' => retry_after.to_i.to_s })
      end

      # The code of a body reader of the location that relays the service
      # (mruby_output_body_reader_code 'Nginx::MCP.read_response'). It reads
      # the JSON-RPC response of an answer of the service, in JSON or in an
      # SSE stream: it records the code of its error, or "ok", for
      # log_variables, and keeps an answer that Cache#serve prepared.
      def read_response
        r = Nginx::Request.new
        store = r.store
        req = store[STORE_REQUEST]
        return if req.nil? || store[STORE_ANSWERED]

        v = Nginx::Var.new
        return if v.upstream_status.to_s.empty?

        body = Nginx::Filter::Body.new
        # #data would copy the body into a Ruby String: the JSON path reads
        # the kept bytes with #json, which raises RuntimeError for a body that
        # the reader could not keep.
        if body.truncated? || body.content_encoding
          store[STORE_RESULT] = 'unread'
          return
        end
        state = store[STORE_CACHE]
        message = begin
                    if r.content_type.to_s.start_with?('text/event-stream')
                      # nil when the reader could not keep the body
                      data = body.data
                      data && sse_message(data, req.id)
                    else
                      # The result is read whole only for an answer that the
                      # cache may keep: a JSON-RPC response without an error
                      # has a result.
                      error = body.json('error')
                      { 'error' => error, 'result' => state ? body.json('result') : error.nil? && {} }
                    end
                  rescue Nginx::JSONError, ArgumentError, RuntimeError
                    nil
                  end
        unless message.is_a?(Hash)
          store[STORE_RESULT] = 'unread'
          return
        end
        error = message['error']
        if error.is_a?(Hash)
          store[STORE_RESULT] = error['code'].to_s
        elsif message['result'].is_a?(Hash)
          store[STORE_RESULT] = 'ok'
          Cache.keep(state, v.status.to_s, message['result'])
        end
      end

      # The JSON-RPC response for the request id in the events of an SSE
      # stream: the first event whose data is an object with "result" or
      # "error" and that id. Notifications before it are skipped.
      def sse_message(data, id)
        data.gsub("\r\n", "\n").split("\n\n").each do |event|
          lines = event.split("\n").select { |l| l.start_with?('data:') }
          next if lines.empty?

          text = lines.map { |l| l[5] == ' ' ? l[6, l.size] : l[5, l.size] }.join("\n")
          message = JSON.parse(text) rescue nil
          next unless message.is_a?(Hash) && message['id'] == id
          return message if message.key?('result') || message.key?('error')
        end
        nil
      end

      # Assigns, in a log handler, the variables PREFIXmethod, PREFIXtool,
      # PREFIXclient, PREFIXclient_version, PREFIXresult and PREFIXcache,
      # which mruby_variable declares, from what the other parts recorded in
      # the request. The values of the arguments are not among them.
      def log_variables(prefix = 'mcp_')
        store = Nginx::Request.new.store
        req = store[STORE_REQUEST]
        return if req.nil?

        v = Nginx::Var.new
        {
          'method' => req.rpc_method,
          'tool' => req.name,
          'client' => req.client_name,
          'client_version' => req.client_version,
          'result' => store[STORE_RESULT],
          'cache' => store[STORE_CACHE_STATE],
        }.each do |name, value|
          next unless value.is_a?(String) && !value.empty?

          value = value.byteslice(0, LOG_VALUE_MAX) if value.bytesize > LOG_VALUE_MAX
          v.set(prefix + name, value)
        end
      end

      # The window of a count: its number since the epoch and the seconds
      # until it ends.
      def window(seconds)
        now = Time.now.to_i
        [now / seconds, seconds - now % seconds]
      end
    end

    # The JSON-RPC request of an HTTP request, read once with
    # Nginx::Request#body_json and kept in Nginx::Request#store, so that every
    # handler of the request, after an internal redirect too, gets the same
    # object. The location needs mruby_enable_read_request_body on.
    class Request
      attr_reader :id, :rpc_method, :name, :protocol_version, :client_name, :client_version, :cursor

      # The request of the current HTTP request.
      def self.current
        store = Nginx::Request.new.store
        store[STORE_REQUEST] ||= new
      end

      def initialize
        r = Nginx::Request.new
        @error = nil
        begin
          jsonrpc = r.body_json('jsonrpc')
          @id = r.body_json('id')
          @rpc_method = r.body_json('method')
          if jsonrpc != '2.0' || !@rpc_method.is_a?(String) || !(@id.nil? || @id.is_a?(String) || @id.is_a?(Integer))
            @error = [INVALID_REQUEST, 'Invalid Request']
            @id = nil unless @id.is_a?(String) || @id.is_a?(Integer)
            return
          end
          @name = r.body_json('params', @rpc_method == 'resources/read' ? 'uri' : 'name') if NAMED_METHODS.include?(@rpc_method)
          meta = r.body_json('params', '_meta')
          if meta.is_a?(Hash)
            @protocol_version = meta['io.modelcontextprotocol/protocolVersion']
            info = meta['io.modelcontextprotocol/clientInfo']
            if info.is_a?(Hash)
              @client_name = info['name'].to_s if info['name'].is_a?(String)
              @client_version = info['version'].to_s if info['version'].is_a?(String)
            end
          end
          @cursor = r.body_json('params', 'cursor')
          @retry = !r.body_json('params', 'inputResponses').nil? || !r.body_json('params', 'requestState').nil?
        rescue Nginx::JSONError
          @error = [PARSE_ERROR, 'Parse error']
          @id = nil
        end
      end

      # true when the request is a tools/call.
      def tool_call?
        @rpc_method == 'tools/call'
      end

      # true when the request retries an earlier one with inputResponses or
      # requestState.
      def retry?
        @retry == true
      end

      # The arguments of a tools/call, read from the body when they are first
      # needed.
      def arguments
        unless @arguments_read
          @arguments = Nginx::Request.new.body_json('params', 'arguments')
          @arguments_read = true
        end
        @arguments
      end

      # Checks the request against the revisions in versions (an Array of
      # Strings) and returns true, or answers it with 400 and returns false:
      #
      # - a body that is not JSON (-32700) or not a JSON-RPC request (-32600);
      # - a protocol version (the header MCP-Protocol-Version, or without it
      #   the version in params._meta) that versions does not hold (-32022,
      #   with the supported versions); a request with neither is of revision
      #   2025-03-26 when versions holds it, as the specification lets such a
      #   server assume, and is refused with -32020 otherwise;
      # - a header MCP-Protocol-Version that differs from the version in the
      #   body, and for revision 2026-07-28 and later, a header
      #   MCP-Protocol-Version, Mcp-Method or Mcp-Name (for tools/call,
      #   resources/read and prompts/get) that is missing or that does not
      #   match the body, after the Base64 form =?base64?...?= is decoded, or
      #   a body without its protocol version (-32020).
      #
      # A request of an earlier revision that versions holds is not checked:
      # its headers are not trusted, and the parts decide it from its body.
      def check(versions = [PROTOCOL_VERSION])
        return MCP.answer(400, @error[0], @error[1]) if @error

        r = Nginx::Request.new
        header_version = header(r, 'MCP-Protocol-Version')
        return mismatch('the header MCP-Protocol-Version appears more than once') if header_version == false

        body_version = @protocol_version.is_a?(String) ? @protocol_version : nil
        if header_version && body_version && header_version != body_version
          return mismatch('the header MCP-Protocol-Version does not match the body')
        end

        # A request without any version is of revision 2025-03-26 only for an
        # endpoint that serves it; otherwise the header is missing.
        requested = header_version || body_version
        if requested.nil?
          return mismatch('the header MCP-Protocol-Version is missing') unless versions.include?('2025-03-26')

          requested = '2025-03-26'
        end
        unless versions.include?(requested)
          return MCP.answer(400, UNSUPPORTED_PROTOCOL_VERSION, 'Unsupported protocol version',
                            { 'supported' => versions, 'requested' => requested })
        end
        return true if requested < PROTOCOL_VERSION

        return mismatch('the header MCP-Protocol-Version is missing') if header_version.nil?
        return mismatch('the protocol version is missing in the body') if body_version.nil?

        method = header(r, 'Mcp-Method')
        return mismatch('the header Mcp-Method is missing') if method.nil?
        return mismatch('the header Mcp-Method appears more than once') if method == false
        return mismatch('the header Mcp-Method does not match the body') unless method == @rpc_method
        return true unless NAMED_METHODS.include?(@rpc_method)

        name = header(r, 'Mcp-Name')
        return mismatch('the header Mcp-Name is missing') if name.nil?
        return mismatch('the header Mcp-Name appears more than once') if name == false

        name = MCP::Request.decode(name)
        return mismatch('the header Mcp-Name does not match the body') unless name && @name.is_a?(String) && name == @name

        true
      end

      # The value of a header encoded as =?base64?...?=, decoded; other values
      # unchanged; nil for an invalid Base64 form.
      def self.decode(value)
        return value unless value.start_with?('=?base64?') && value.end_with?('?=') && value.bytesize >= 11

        encoded = value.byteslice(9, value.bytesize - 11)
        decoded = encoded.unpack('m')[0]
        [decoded].pack('m').delete("\n") == encoded ? decoded : nil
      end

      private

      # The value of the header, nil when it is missing, false when it appears
      # more than once.
      def header(r, name)
        value = r.headers_in[name]
        return false if value.is_a?(Array)

        value
      end

      def mismatch(why)
        MCP.answer(400, HEADER_MISMATCH, 'Header mismatch: ' + why)
      end
    end

    # Fixed windows of a count in a shared dictionary, which every worker of
    # one nginx shares. The count of a window is an entry whose time to live
    # ends with the window.
    module Counter
      # The count of the window after this call, and the seconds until the
      # window ends; nil for the count when the zone has no room for it.
      def count(dict, prefix, seconds, *parts)
        index, reset = MCP.window(seconds)
        key = prefix + index.to_s + ':' + Digest::SHA256.hexdigest(parts.join("\0"))
        [Nginx::SharedDict[dict].incr(key, 1, reset), reset]
      rescue Nginx::SharedDict::FullError => e
        Nginx.log Nginx::LOG_ERR, "#{self.class}: the shared dictionary #{dict} is full (#{e.message})"
        [nil, reset]
      end
    end

    # A limit of the calls of a principal to one tool (the name of a
    # tools/call, or the method of another request) in each window of
    # `window` seconds, counted in the shared dictionary `dict`.
    class Limit
      include Counter

      def initialize(dict, limit, window, policy = 'mcp')
        raise ArgumentError, 'the limit must be an Integer of 0 or more' unless limit.is_a?(Integer) && limit >= 0
        raise ArgumentError, 'the window must be an Integer of 1 or more seconds' unless window.is_a?(Integer) && window >= 1
        raise ArgumentError, 'the policy name must have no quote, backslash or control character' unless Limit.policy_name?(policy)

        @dict = dict
        @limit = limit
        @window = window
        @policy = policy
      end

      def self.policy_name?(name)
        name.is_a?(String) && !name.empty? && name.bytes.all? { |b| b >= 0x20 && b < 0x7f && b != 0x22 && b != 0x5c }
      end

      # Counts the call and returns true, or answers 429 with RateLimit,
      # RateLimit-Policy and Retry-After and returns false above the limit.
      def check(principal, request)
        subject = request.tool_call? ? request.name.to_s : request.rpc_method.to_s
        n, reset = count(@dict, 'mcp-limit:', @window, principal.to_s, subject)
        # A call that cannot be counted is refused: the limit holds.
        if n.nil?
          return MCP.answer(503, SERVICE_UNAVAILABLE, 'The gateway cannot count the call', nil, { 'Retry-After' => reset.to_s })
        end
        return true if n <= @limit

        MCP.answer(429, LIMIT_EXCEEDED, 'Rate limit exceeded', { 'limit' => @limit, 'window' => @window, 'retryAfter' => reset }, {
                     'RateLimit-Policy' => "\"#{@policy}\";q=#{@limit};w=#{@window}",
                     'RateLimit' => "\"#{@policy}\";a=0;w=#{reset}",
                     'Retry-After' => reset.to_s,
                   })
      end
    end

    # The detection of repeated calls: a tools/call of a principal with the
    # same tool and the same arguments more than `threshold` times in a
    # window of `window` seconds is refused. The shared dictionary `dict`
    # keeps a count under a SHA-256 of the principal, the tool and the
    # arguments as JSON with their keys sorted, not the arguments.
    class Repeat
      include Counter

      def initialize(dict, threshold, window)
        raise ArgumentError, 'the threshold must be an Integer of 1 or more' unless threshold.is_a?(Integer) && threshold >= 1
        raise ArgumentError, 'the window must be an Integer of 1 or more seconds' unless window.is_a?(Integer) && window >= 1

        @dict = dict
        @threshold = threshold
        @window = window
      end

      # Counts the call and returns true, or answers 429 with Retry-After and
      # returns false above the threshold. Other requests than tools/call
      # pass uncounted.
      def check(principal, request)
        return true unless request.tool_call?

        n, reset = count(@dict, 'mcp-repeat:', @window, principal.to_s, request.name.to_s, MCP.canonical_json(request.arguments))
        # A call that cannot be counted passes: the detection is a heuristic,
        # and a zone that callers fill with arguments must not stop others.
        return true if n.nil? || n <= @threshold

        MCP.answer(429, REPEATED_CALL, 'The call repeats an earlier call with the same arguments', { 'retryAfter' => reset },
                   { 'Retry-After' => reset.to_s })
      end
    end

    # A cache of the answers of server/discover and tools/list in the shared
    # dictionary `dict`, kept as their ttlMs and cacheScope of MCP 2026-07-28
    # allow. An answer whose result is longer than max_size bytes is not kept.
    # namespace separates the answers of several services in one dictionary.
    class Cache
      METHODS = %w[server/discover tools/list].freeze
      # The longest time to live of an entry, in milliseconds: a year. A
      # longer ttlMs is kept for a year.
      TTL_MS_MAX = 365 * 86_400 * 1000

      def initialize(dict, max_size = 65_536, namespace = '')
        @dict = dict
        @max_size = max_size
        @namespace = namespace.to_s
      end

      # In an access handler: answers the request from the cache and returns
      # true, or returns false and prepares the body reader
      # (Nginx::MCP.read_response) to keep the answer of the service. token
      # is the credential of the request (the value of Authorization): an
      # answer with cacheScope "private" is kept under a SHA-256 of it and
      # returned only to requests with the same token.
      def serve(request, token)
        r = Nginx::Request.new
        store = r.store
        return false unless METHODS.include?(request.rpc_method) && !request.id.nil? && !request.retry?

        # The server and the path of the request name the MCP endpoint, whose
        # answers differ from those of another endpoint of the same nginx.
        v = Nginx::Var.new
        base = [@namespace, v.server_name.to_s, v.server_port.to_s, r.uri, request.rpc_method,
                request.protocol_version.to_s, MCP.canonical_json(request.cursor)].join("\0")
        public_key = 'mcp-cache:public:' + Digest::SHA256.hexdigest(base)
        token = token.to_s
        private_key = token.empty? ? nil : 'mcp-cache:private:' + Digest::SHA256.hexdigest(base + "\0" + Digest::SHA256.hexdigest(token))
        store[STORE_CACHE] = [@dict, public_key, private_key, @max_size]
        dict = Nginx::SharedDict[@dict]
        entry = dict.get(public_key)
        entry = dict.get(private_key) if entry.nil? && private_key
        result = Cache.fresh(entry)
        if result.nil?
          store[STORE_CACHE_STATE] = 'miss'
          return false
        end
        store[STORE_CACHE_STATE] = 'hit'
        MCP.reply(200, '{"jsonrpc":"2.0","id":' + MCP.canonical_json(request.id) + ',"result":' + result + '}', 'ok')
        true
      end

      # The result of an entry, with ttlMs set to the milliseconds that are
      # left, or nil when the entry is missing or has expired. An entry is the
      # time at which it expires, in milliseconds since the epoch, a line end,
      # and the JSON of the result without ttlMs.
      def self.fresh(entry)
        return nil unless entry.is_a?(String)

        expires, json = entry.split("\n", 2)
        left = expires.to_i - (Time.now.to_f * 1000).to_i
        return nil if left <= 0 || json.nil? || !json.start_with?('{')

        json == '{}' ? '{"ttlMs":' + left.to_s + '}' : '{"ttlMs":' + left.to_s + ',' + json[1, json.size - 1]
      end

      # Keeps the result of an answer of the service with status 200 for the
      # request that #serve prepared (state), when the result is complete and
      # its ttlMs and cacheScope allow it.
      def self.keep(state, status, result)
        return if state.nil? || status != '200'
        return unless (result['resultType'] || 'complete') == 'complete'

        dict, public_key, private_key, max_size = state
        ttl = result['ttlMs']
        return unless ttl.is_a?(Integer) && ttl > 0

        key = case result['cacheScope']
              when 'public' then public_key
              when 'private' then private_key
              end
        return if key.nil?

        rest = {}
        result.each { |k, v| rest[k] = v unless k == 'ttlMs' }
        json = MCP.canonical_json(rest)
        return if json.bytesize > max_size

        ttl = TTL_MS_MAX if ttl > TTL_MS_MAX
        expires = (Time.now.to_f * 1000).to_i + ttl
        begin
          Nginx::SharedDict[dict].set(key, expires.to_s + "\n" + json, ttl / 1000.0)
        rescue Nginx::SharedDict::FullError => e
          Nginx.log Nginx::LOG_WARN, "Nginx::MCP::Cache: #{e.message}; the answer is not cached"
        end
      end
    end
  end
end
