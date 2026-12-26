# Nginx::MCP: the parts of an MCP gateway in nginx. The operator's handlers
# call them.
#
# For operators who run their own MCP service behind nginx
# (docs/guides/mcp-gateway.md):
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
# For operators who put nginx in front of MCP servers that others run
# (docs/guides/mcp-tool-authorization.md):
#
# - Nginx::MCP.unauthorized, .insufficient_scope and .method_not_found answer
#   the refusals with the status and the WWW-Authenticate header that MCP
#   authorization asks for;
# - Nginx::MCP::Policy decides which tools a principal, tenant or profile may
#   call, and Nginx::MCP::Request#check_tenant refuses a request that names
#   another tenant in an argument or a header;
# - Nginx::MCP::Pin pins the definition of each tool from the answers of
#   tools/list, which Nginx::MCP.read_response reads before the client gets
#   them, refuses the calls of a tool whose definition changed, and checks the
#   headers Mcp-Param-* of a call with the x-mcp-header marks of its
#   definition.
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
    METHOD_NOT_FOUND = -32601
    HEADER_MISMATCH = -32020
    UNSUPPORTED_PROTOCOL_VERSION = -32022

    # The errors of these parts. JSON-RPC 2.0 reserves -32768 to -32000; MCP
    # 2026-07-28 keeps -32020 to -32099 of it for its own codes and asks that
    # other codes be allocated outside the range of JSON-RPC 2.0.
    LIMIT_EXCEEDED = -31001
    REPEATED_CALL = -31002
    SERVICE_UNAVAILABLE = -31003
    AUTHORIZATION_REQUIRED = -31004
    INSUFFICIENT_SCOPE = -31005
    TOOL_NOT_ALLOWED = -31006
    TOOL_NOT_PINNED = -31007

    # The methods whose name or URI the client mirrors into Mcp-Name.
    NAMED_METHODS = %w[tools/call resources/read prompts/get].freeze

    # The methods for which the parts decide something of their own.
    METHODS = (NAMED_METHODS + %w[tools/list server/discover]).freeze

    # The list of tools in a JSON-RPC response of tools/list.
    TOOLS_PATH = %w[result tools].freeze

    # The error in a JSON-RPC response.
    ERROR_PATH = %w[error].freeze

    # The characters at which some clients end a line of an SSE stream besides
    # CR and LF, as String#splitlines of Python does: VT, FF, FS, GS, RS, NEL,
    # LS and PS. NEL of ISO-8859-1 is one byte, which UTF-8 has inside others:
    # String#b finds it there in a build whose Strings count characters too.
    LINE_ENDS = ["\v", "\f", "\x1c", "\x1d", "\x1e", "\u0085", "\u2028", "\u2029"].freeze
    LINE_ENDS_LATIN = (LINE_ENDS + ["\x85".b]).freeze

    # The characters outside ASCII that some clients take for a letter of a
    # name, and that letter (see fold).
    LETTERS = { "\u017f".b => 's', "\u212a".b => 'k', "\u0130".b => 'i', "\u0131".b => 'i' }.freeze

    # The byte order mark of UTF-8, which an SSE stream may start with.
    BYTE_ORDER_MARK = "\xEF\xBB\xBF".freeze

    # The charsets of an answer whose JSON the pinning compares. The others than
    # UTF-8 have the bytes of ASCII, so that they change no more than letters
    # inside the strings.
    CHARSETS_UTF_8 = %w[utf-8 utf8].freeze
    CHARSETS = (CHARSETS_UTF_8 + %w[us-ascii iso-8859-1 windows-1252]).freeze

    # The longest value that log_variables assigns, in bytes.
    LOG_VALUE_MAX = 256

    # The keys of the values that the parts keep in Nginx::Request#store.
    STORE_REQUEST = 'nginx.mcp.request'.freeze
    STORE_ANSWERED = 'nginx.mcp.answered'.freeze
    STORE_RESULT = 'nginx.mcp.result'.freeze
    STORE_CACHE = 'nginx.mcp.cache'.freeze
    STORE_CACHE_STATE = 'nginx.mcp.cache_state'.freeze
    STORE_PIN = 'nginx.mcp.pin'.freeze

    class << self
      # JSON of a value with the keys of every object sorted, so that equal
      # values give equal text.
      def canonical_json(value)
        case value
        when String
          JSON.generate(value)
        when Hash
          '{' + value.keys.map(&:to_s).sort.map { |k| JSON.generate(k) + ':' + canonical_json(value[k]) }.join(',') + '}'
        when Array
          '[' + value.map { |v| canonical_json(v) }.join(',') + ']'
        when Integer
          # the JSON of an Integer of any size
          value.to_s
        when Symbol
          canonical_json(value.to_s)
        else
          JSON.generate(value)
        end
      end

      # The same with the members of every object in their order.
      def ordered_json(value)
        case value
        when Hash
          '{' + value.map { |k, v| JSON.generate(k.to_s) + ':' + ordered_json(v) }.join(',') + '}'
        when Array
          '[' + value.map { |v| ordered_json(v) }.join(',') + ']'
        else
          canonical_json(value)
        end
      end

      # true when value holds more than max values in its objects and arrays,
      # at any depth. It counts no further than that.
      def larger?(value, max)
        stack = [value]
        count = 0
        until stack.empty?
          value = stack.pop
          next unless value.is_a?(Hash) || value.is_a?(Array)

          count += value.size
          return true if count > max

          stack.concat(value.is_a?(Hash) ? value.values : value)
        end
        false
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
      # headers of the Hash headers, from a phase handler. An Array has the
      # values of several headers of one name, as in the headers of the
      # response of a subrequest. Returns false.
      def answer(status, code, message, data = nil, headers = nil)
        req = Nginx::Request.new.store[STORE_REQUEST]
        reply(status, error_body(req && req.id, code, message, data), code.to_s, headers)
        false
      end

      # Answers the request with status and the JSON text body.
      def reply(status, body, result, headers = nil)
        r = Nginx::Request.new
        headers.each { |name, value| r.headers_out[name] = value.is_a?(Array) ? value.map(&:to_s) : value.to_s } if headers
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

      # Answers 401 with WWW-Authenticate: Bearer resource_metadata="URL",
      # with scope="SCOPE" when scope is given, and with
      # error="invalid_token" when the request carried a Bearer token in
      # its Authorization header (RFC 6750, section 3.1: a request without
      # credentials gets no error code), and the error -31004. resource_metadata is the URL of
      # the protected resource metadata (RFC 9728). A header of another
      # scheme than Bearer counts as no credentials, as RFC 6750 says of an
      # unsupported authentication method. Returns false.
      def unauthorized(resource_metadata, scope = nil)
        challenge = 'Bearer resource_metadata=' + MCP.quoted(resource_metadata, 'resource_metadata')
        challenge += ', scope=' + MCP.quoted(scope, 'scope') unless scope.nil?
        authorization = Nginx::Request.new.headers_in['Authorization']
        given = authorization.is_a?(String) && authorization.downcase.start_with?('bearer ')
        challenge += ', error="invalid_token"' if given
        Request.current rescue nil
        answer(401, AUTHORIZATION_REQUIRED, given ? 'The access token is not valid' : 'Authorization required', nil,
               { 'WWW-Authenticate' => challenge })
      end

      # Answers 403 with WWW-Authenticate: Bearer error="insufficient_scope",
      # scope="SCOPE", resource_metadata="URL" and, when description is
      # given, error_description, and the error -31005 with data
      # {"scope": SCOPE}. scope holds the scopes that the call needs,
      # separated by spaces. Returns false.
      def insufficient_scope(scope, resource_metadata, description = nil)
        challenge = 'Bearer error="insufficient_scope", scope=' + MCP.quoted(scope, 'scope') +
                    ', resource_metadata=' + MCP.quoted(resource_metadata, 'resource_metadata')
        challenge += ', error_description=' + MCP.quoted(description, 'description') unless description.nil?
        Request.current rescue nil
        answer(403, INSUFFICIENT_SCOPE, description || 'The access token does not have the scope that the request needs',
               { 'scope' => scope }, { 'WWW-Authenticate' => challenge })
      end

      # Answers 404 and the error -32601 (Method not found), which MCP
      # 2026-07-28 asks of a server that does not serve the method of the
      # request. Returns false.
      def method_not_found
        Request.current rescue nil
        answer(404, METHOD_NOT_FOUND, 'Method not found')
      end

      # value as a quoted string of a header parameter. Raises ArgumentError
      # for a value that is not a String or that holds a quote, a backslash,
      # a control character or a byte outside ASCII.
      def quoted(value, what)
        unless value.is_a?(String) && value.bytes.all? { |b| b >= 0x20 && b < 0x7f && b != 0x22 && b != 0x5c }
          raise ArgumentError, "the #{what} must be a String without a quote, backslash, control character or non-ASCII byte"
        end

        '"' + value + '"'
      end

      # The code of a body reader of the location that relays the service
      # (mruby_output_body_reader_code 'Nginx::MCP.read_response'). It reads
      # the JSON-RPC response of an answer of the service, in JSON or in an
      # SSE stream: it records the code of its error, or "ok", for
      # log_variables, pins the tools of an answer of tools/list that
      # Pin#check prepared, and keeps an answer that Cache#serve prepared.
      # nginx holds the answer that Pin#check prepared back until this method
      # has compared its definitions and releases it; the client gets 502 for
      # one that it could not read.
      def read_response
        r = Nginx::Request.new
        store = r.store
        req = store[STORE_REQUEST]
        pin = store[STORE_PIN]
        held = pin && Nginx::Filter::Body.new.held?
        v = Nginx::Var.new
        # An answer from proxy_cache has no $upstream_status: the pinning
        # reads it as well.
        if req.nil? || store[STORE_ANSWERED] || (!held && v.upstream_status.to_s.empty?)
          Nginx::Filter::Body.new.release if held
          return
        end

        status = v.status.to_s
        # Only an answer of the backend with a status of success changes the
        # records of the pinning: a 502 of nginx or another status, which a
        # client takes for an error, changes none of them.
        pin = nil unless status.start_with?('2')
        return read_answer(r, store, req, status, nil) if pin.nil?

        begin
          compared = read_answer(r, store, req, status, pin)
        rescue Exception => e # rubocop:disable Lint/RescueException
          # The calls stop when the pinning does not see the answer to its
          # end, whatever kept it from that.
          store[STORE_RESULT] = 'unread'
          compared = Pin.unread(pin, "#{e.class}: #{e.message}")
        end
        Nginx::Filter::Body.new.release if compared
      end

      # Reads the answer. Returns false when the client does not get it: the
      # pinning has marked the backend as unread for it, or found in a stream
      # neither a response to the request nor a list of tools. Returns true
      # otherwise.
      def read_answer(r, store, req, status, pin)
        body = Nginx::Filter::Body.new
        # #data would copy the body into a Ruby String: the JSON path reads
        # the kept bytes with #json, which raises RuntimeError for a body that
        # the reader could not keep.
        if body.truncated? || body.content_encoding
          store[STORE_RESULT] = 'unread'
          return true if pin.nil?

          return Pin.unread(pin, body.truncated? ? 'it is larger than the max_size of the body reader' : 'it is compressed (Content-Encoding: ' + body.content_encoding.to_s + ')')
        end

        type = r.content_type.to_s.downcase
        if pin && body.size > 0 && !charset?(type, CHARSETS)
          store[STORE_RESULT] = 'unread'
          return Pin.unread(pin, 'its Content-Type has another charset than UTF-8')
        end

        # The response, for the log and the cache; the results that the
        # pinning compares, and what it could not read.
        message = nil
        results = []
        unread = nil
        answered = true
        if type.start_with?('text/event-stream')
          # nil when the reader could not keep the body
          data = body.data
          if data.nil?
            unread = 'the body reader could not keep it'
          elsif pin
            message, results, unread, answered = read_events(data, req.id, charset?(type, CHARSETS_UTF_8) ? LINE_ENDS : LINE_ENDS_LATIN)
          else
            message = sse_message(data, req.id)
          end
        else
          begin
            # The result is read whole only for an answer that the cache may
            # keep or the pinning reads: a JSON-RPC response without an error
            # has a result. The error, which can have values of the request, is
            # for the log alone, so it is read after the result.
            whole = pin || store[STORE_CACHE]
            results << body.json('result', reject_case_variants: true) if whole
            error = body.json('error', reject_case_variants: true)
            result = whole ? results[0] : error.nil? && {}
            message = { 'error' => error, 'result' => result }
            unread = 'it is an array' if pin && error.nil? && result.nil? && body.data.lstrip.start_with?('[')
          rescue Nginx::JSONError, ArgumentError, RuntimeError => e
            # An empty body, and a page of HTML with which a filter in front of
            # the server refuses the request of one client, have nothing that a
            # client could read either.
            if pin && results.empty? && body.size > 0
              data = body.data
              unread = e.message if definitions?(data) && !html?(type, data)
            end
          end
        end
        read = pin.nil? || Pin.read(pin, results, unread)

        if !message.is_a?(Hash) || unread
          store[STORE_RESULT] = 'unread'
        elsif message['error'].is_a?(Hash)
          store[STORE_RESULT] = message['error']['code'].to_s
        elsif message['result'].is_a?(Hash)
          store[STORE_RESULT] = 'ok'
          # In a location that pins tools/list, the cache keeps only the
          # answers that the pinning has read.
          Cache.keep(store[STORE_CACHE], status, message['result']) if read
        end
        return false if read.nil?
        return true if read || answered

        Nginx.log Nginx::LOG_ERR, "Nginx::MCP::Pin: the answer of tools/list of the backend #{pin[2]} has no response to the request"
        false
      end

      # The JSON-RPC response for the request id in the events of an SSE
      # stream: the first event whose data is an object with "result" or
      # "error" and that id. Notifications before it are skipped.
      def sse_message(data, id)
        each_event(without_bom(data)) do |text, _name|
          message = event_json(text)
          return message if response?(message, id)
        end
        nil
      end

      # What an SSE stream has for the pinning: the response for the request
      # id, the result of every event that has one, whatever its id and the
      # name of the event, as clients differ in the events that they take,
      # the reason why an event could not be read, or nil, and whether the
      # stream has an answer to the request: the response, or an error with a
      # value that the gateway cannot read. An event that no
      # client takes for a message, of another name than "message" and without
      # an object or array in its data, is left out (a keep-alive). A client
      # that also ends a line at one of line_ends could find an event in a line
      # that is not data, or in the data of an event that is left out; in the
      # data of a message, these characters are inside the strings of its JSON.
      # Clients also differ at a CR alone, which ends a line for some only, at a
      # line with a field that a stream does not have, which is data for one that
      # leaves out a second byte order mark, or its bytes as the characters
      # U+00EF U+00BB U+00BF, and after a byte order mark, whose line a client
      # that leaves out none does not have.
      def read_events(data, id, line_ends)
        response = nil
        results = []
        failed = false
        marked = data.start_with?(BYTE_ORDER_MARK)
        data = without_bom(data)
        # a client can go by another media type in the Content-Type
        unread = 'it is JSON in place of a stream' if data.lstrip.start_with?('{', '[')
        if data.include?("\r")
          data = data.gsub("\r\n", "\n")
          unread ||= 'a line ends with a CR alone' if data.include?("\r")
        end
        unread ||= 'the data after a byte order mark has more than one line' if marked && split_data?(data)
        line_ends = nil unless line_end?(data, line_ends)
        if line_ends && data.gsub("\r", "\n").split("\n").any? { |line| !line.start_with?('data:') && line_end?(line, line_ends) }
          unread ||= 'a line has a character at which some clients end it'
        end
        others = []
        each_event(data, others) do |text, name|
          message = event_json(text)
          case message
          when Hash
            response ||= message if response?(message, id)
            unread ||= 'an event has a result in another case' if case_variant?(message, 'result')
            results << message['result']
          when Array
            unread ||= 'an event has an array'
          when nil
            if name.empty? || name == 'message' || object?(text)
              if definitions?(text)
                unread ||= 'an event is not JSON that the gateway reads'
              else
                failed ||= Nginx.json_member?(text, ERROR_PATH)
              end
            elsif line_ends && line_end?(text, line_ends)
              unread ||= 'a line has a character at which some clients end it'
            end
          end
        end
        unread ||= 'a line has a field that a stream does not have' unless others.empty?
        [response, results, unread, !response.nil? || failed]
      end

      # true when the first event of a stream starts with a line of data and has
      # another one.
      def split_data?(data)
        first, *rest = data[0, data.index("\n\n") || data.size].split("\n")
        !first.nil? && first.start_with?('data:') && rest.any? { |line| line.start_with?('data:') }
      end

      # true when the data of an event, which is no JSON, has an object or an
      # array after white space, also after that outside ASCII, which some
      # clients leave out.
      def object?(text)
        i = 0
        i += 1 while (byte = text.getbyte(i)) && (byte <= 0x20 || byte >= 0x7f)
        [0x7b, 0x5b].include?(byte)
      end

      def line_end?(text, marks)
        marks.any? { |mark| text.include?(mark) }
      end

      # true when a Content-Type, in lower case, names no charset, or only
      # those of charsets.
      def charset?(type, charsets)
        return true unless type.include?('charset')

        type.split(';').all? do |parameter|
          !parameter.include?('charset') || charsets.include?(parameter.split('=', 2)[1].to_s.delete('"').strip)
        end
      end

      # Whether a text that could not be read has a list of tools for a
      # client: false for valid JSON without one, such as an error whose data
      # has a value of the request that the gateway cannot read. A request of
      # one client could otherwise stop the calls of the others.
      def definitions?(text)
        text.nil? || Nginx.json_member?(text, TOOLS_PATH)
      rescue Nginx::JSONError
        true
      end

      # true for a page of HTML that is neither JSON nor a stream, also for a
      # client that looks for the media type anywhere in the Content-Type.
      def html?(type, text)
        !text.nil? && type.start_with?('text/html') && !type.include?('text/event-stream') && text.lstrip.start_with?('<')
      end

      # true for the JSON-RPC response with the id.
      def response?(message, id)
        message.is_a?(Hash) && message['id'] == id && (message.key?('result') || message.key?('error'))
      end

      # The value of the data of an event, or nil when it cannot be read as
      # JSON (also for null, which is no message).
      def event_json(text)
        Nginx.read_json(text)
      rescue Nginx::JSONError, ArgumentError
        nil
      end

      # Yields the data and the name ('' without one) of each event of an SSE
      # stream that has data, as the HTML Standard reads a stream after its byte
      # order mark: a line ends with CR LF, LF or CR, and the lines "data" of an
      # event are joined with LF. An event at the end of the stream without the
      # blank line after it is yielded as well. others gets the lines with
      # another field than those of a stream.
      def each_event(data, others = [])
        data = data.gsub("\r\n", "\n").gsub("\r", "\n") if data.include?("\r")
        data.split("\n\n").each do |event|
          name = ''
          text = nil
          event.split("\n").each do |line|
            if line.start_with?('data:')
              value = line.byteslice(line.getbyte(5) == 0x20 ? 6 : 5, line.bytesize)
              text ? text << "\n" << value : text = value
            elsif line == 'data'
              text ? text << "\n" : text = ''
            elsif line.start_with?('event:')
              name = line.byteslice(line.getbyte(6) == 0x20 ? 7 : 6, line.bytesize)
            elsif line == 'event'
              name = ''
            elsif !line.empty? && !line.start_with?(':', 'id:', 'retry:') && line != 'id' && line != 'retry'
              others << line
            end
          end
          yield text, name unless text.nil? || text.strip.empty?
        end
      end

      # data without the byte order mark of UTF-8
      def without_bom(data)
        data.start_with?(BYTE_ORDER_MARK) ? data.byteslice(3, data.bytesize - 3) : data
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

      # true when hash has another name that a client could take for name, as
      # reject_case_variants: true of Nginx::Request#body_json compares them
      # (see fold).
      def case_variant?(hash, name)
        size = name.size
        hash.keys.any? do |key|
          (key.size == size || key.include?("\0") || !key.ascii_only?) && key != name && fold(key) == fold(name)
        end
      end

      # name as a receiver could take it: with its case removed, also that of
      # the characters outside ASCII that some take for a letter, and up to its
      # first NUL, where a receiver in C ends it.
      def fold(name)
        nul = name.index("\0")
        name = name[0, nul] if nul
        unless name.ascii_only?
          name = name.b
          LETTERS.each { |character, letter| name = name.gsub(character, letter) }
        end
        name.downcase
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
    #
    # A server that does not tell the case of names apart takes "Name" for
    # "name", and one in C "name\u0000", and would read another request than
    # the one that the parts decided about. The parts therefore refuse a body
    # in which a name that they read also appears in such a form (MCP.fold), as
    # they refuse a repeated name.
    class Request
      # The names that the parts read in each request, each group with one pass
      # over its object. body_json_members refuses a body that has one of them
      # twice or also in another case.
      TOP = [[].freeze, %w[jsonrpc id method].freeze].freeze
      PARAMS = %w[params].freeze
      PARAM_NAMES = %w[cursor inputResponses requestState].freeze
      # NAMED_METHODS, with the name or the URI that the client mirrors
      NAMED_PARAMS = {
        'tools/call' => (PARAM_NAMES + ['name']).freeze,
        'prompts/get' => (PARAM_NAMES + ['name']).freeze,
        'resources/read' => (PARAM_NAMES + ['uri']).freeze,
      }.freeze
      META = [%w[params _meta].freeze,
              %w[io.modelcontextprotocol/protocolVersion io.modelcontextprotocol/clientInfo progressToken].freeze].freeze
      # The longest id and progressToken, in bytes. The answer of the server
      # has the id, and each notification of progress the token, so that a
      # longer one could make the answer of tools/list larger than what the
      # pinning reads.
      ID_MAX = 1024
      POST = 'POST'.freeze
      CONTENT_TYPE = 'Content-Type'.freeze
      CONTENT_ENCODING = 'Content-Encoding'.freeze
      JSON_TYPE = 'application/json'.freeze
      # The parameters of a Content-Type, in lower case, that name UTF-8.
      UTF_8 = %w[charset=utf-8 charset="utf-8" charset=utf8 charset="utf8"].freeze

      attr_reader :id, :rpc_method, :name, :protocol_version, :client_name, :client_version, :cursor, :progress_token

      # The request of the current HTTP request.
      def self.current
        store = Nginx::Request.new.store
        store[STORE_REQUEST] ||= new
      end

      def initialize
        r = Nginx::Request.new
        @error = nil
        begin
          jsonrpc, @id, @rpc_method = r.body_json_members(*TOP)
          if jsonrpc != '2.0' || !Request.method?(@rpc_method) || !(@id.nil? || Request.id?(@id))
            @error = [INVALID_REQUEST, 'Invalid Request']
            @id = nil unless Request.id?(@id)
            return
          end
          @cursor, responses, state, @name = r.body_json_members(PARAMS, NAMED_PARAMS[@rpc_method] || PARAM_NAMES)
          @retry = !responses.nil? || !state.nil?
          @protocol_version, info, @progress_token = r.body_json_members(*META)
          if info.is_a?(Hash)
            @client_name = info['name'].to_s if info['name'].is_a?(String)
            @client_version = info['version'].to_s if info['version'].is_a?(String)
          end
        rescue Nginx::JSONError
          @error = [PARSE_ERROR, 'Parse error']
          @id = nil
        end
      end

      # true for a value that the method of a request may have: a String that
      # no server can take for another one of METHODS, for example
      # "tools/call\u0000" (MCP.fold).
      def self.method?(value)
        return false unless value.is_a?(String)
        return true if METHODS.include?(value)

        !METHODS.include?(MCP.fold(value))
      end

      # true for a value that an id of a request may have: an Integer, or a
      # String of up to ID_MAX bytes. body_json refuses a longer number.
      def self.id?(value)
        value.is_a?(Integer) || (value.is_a?(String) && value.bytesize <= ID_MAX)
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
          @arguments = Nginx::Request.new.body_json('params', 'arguments', reject_case_variants: true)
          @arguments_read = true
        end
        @arguments
      end

      # Checks the request against the revisions in versions (an Array of
      # Strings) and returns true, or answers it and returns false, with 405
      # and -32600 for another method of HTTP than POST, with which MCP sends
      # every JSON-RPC message, with 415 and -32600 for
      #
      # - a Content-Type other than application/json, without a charset or
      #   with UTF-8 (a request without the header passes), and a
      #   Content-Encoding other than identity: the service would read
      #   another text from the body than the parts;
      #
      # and with 400 for
      #
      # - a body that is not JSON (-32700) or not a JSON-RPC request (-32600;
      #   its id is an Integer or a String of up to 1024 bytes), or that has a
      #   name that the parts read twice or in another case as well (-32700);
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
        r = Nginx::Request.new
        unless r.method == POST
          return MCP.answer(405, INVALID_REQUEST, 'Invalid Request: an MCP request is a POST', nil, { 'Allow' => 'POST' })
        end
        return MCP.answer(400, @error[0], @error[1]) if @error

        headers = r.headers_in
        unless json_type?(header(headers, CONTENT_TYPE))
          return MCP.answer(415, INVALID_REQUEST, 'Invalid Request: the body must be application/json in UTF-8')
        end
        coding = header(headers, CONTENT_ENCODING)
        unless coding.nil? || (coding && (coding.empty? || coding.downcase == 'identity'))
          return MCP.answer(415, INVALID_REQUEST, 'Invalid Request: the body must have no Content-Encoding', nil,
                            { 'Accept-Encoding' => 'identity' })
        end

        header_version = header(headers, 'MCP-Protocol-Version')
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

        method = header(headers, 'Mcp-Method')
        return mismatch('the header Mcp-Method is missing') if method.nil?
        return mismatch('the header Mcp-Method appears more than once') if method == false
        return mismatch('the header Mcp-Method does not match the body') unless method == @rpc_method
        return true unless NAMED_METHODS.include?(@rpc_method)

        name = header(headers, 'Mcp-Name')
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

      # Checks that every place of sources that names a tenant names tenant,
      # the tenant of the validated principal, and returns true, or answers
      # 403 with the error -31006 and returns false. A source is the name of
      # a header (a String; its Base64 form =?base64?...?= is decoded), or
      # the path of a value under params of the JSON-RPC body (an Array, for
      # example ["arguments", "tenant"]). A source that the request does not
      # have passes; a header given twice, a value that is not a String, and
      # a body whose path cannot be read, for example as a name of it appears
      # in another case, are refused.
      def check_tenant(tenant, *sources)
        tenant = tenant.to_s
        r = Nginx::Request.new
        headers = r.headers_in
        sources.each do |source|
          value = case source
                  when String
                    given = header(headers, source)
                    # an invalid Base64 form is refused, not taken as absent
                    given.is_a?(String) ? MCP::Request.decode(given) || false : given
                  when Array
                    begin
                      r.body_json('params', *source, reject_case_variants: true)
                    rescue Nginx::JSONError
                      false
                    end
                  else
                    raise ArgumentError, 'a source of the tenant is the name of a header (a String) or a path under params (an Array)'
                  end
          next if value.nil?
          return MCP.answer(403, TOOL_NOT_ALLOWED, 'The request names another tenant') unless value.is_a?(String) && value == tenant
        end
        true
      end

      private

      # true for the value of a Content-Type (nil without the header, false
      # for one given twice) that says JSON in UTF-8. JSON has no parameters;
      # those with another name than charset pass, but not with a quoted
      # value, which can hold a ";".
      def json_type?(value)
        return true if value.nil? || value == JSON_TYPE
        return false unless value

        type, *parameters = value.downcase.split(';').map { |part| part.strip }
        type == JSON_TYPE && parameters.all? do |parameter|
          parameter.start_with?('charset') ? UTF_8.include?(parameter) : !parameter.include?('"')
        end
      end

      # The value of the header, nil when it is missing, false when it appears
      # more than once.
      def header(headers, name)
        value = headers[name]
        value.is_a?(Array) ? false : value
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
        [Nginx::SharedDict[dict].incr(count_key(prefix, index, parts), 1, reset), reset]
      rescue Nginx::SharedDict::FullError => e
        Nginx.log Nginx::LOG_ERR, "#{self.class}: the shared dictionary #{dict} is full (#{e.message})"
        [nil, reset]
      end

      # Removes the count of the window.
      def uncount(dict, prefix, seconds, *parts)
        Nginx::SharedDict[dict].delete(count_key(prefix, MCP.window(seconds)[0], parts))
      end

      def count_key(prefix, index, parts)
        prefix + index.to_s + ':' + Digest::SHA256.hexdigest(parts.join("\0"))
      end
    end

    # A limit of the calls of a principal to one tool (the name of a
    # tools/call, or the method of another request) in each window of
    # `window` seconds, counted in the shared dictionary `dict`.
    class Limit
      include Counter

      # The names of tools and methods that count apart for one principal in
      # one window. The client chooses the names, also those of tools that the
      # service does not have, so the names after these share one count: a
      # principal takes the room of up to NAMES_MAX + 2 counts.
      NAMES_MAX = 100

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
        principal = principal.to_s
        subject = request.tool_call? ? request.name.to_s : request.rpc_method.to_s
        n, reset = count(@dict, 'mcp-limit:', @window, principal, subject)
        if n == 1
          # the first call to this name in the window
          names, = count(@dict, 'mcp-limit-names:', @window, principal)
          if names.nil? || names > NAMES_MAX
            uncount(@dict, 'mcp-limit:', @window, principal, subject)
            n, reset = count(@dict, 'mcp-limit-rest:', @window, principal)
          end
        end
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

      # The most values of the arguments whose names are sorted. A body of
      # 1 MiB can have 100,000, whose sort would keep the worker from its
      # other requests for some tenths of a second; the arguments above this
      # are compared in the order in which the client wrote them.
      SORTED_MAX = 1000

      def initialize(dict, threshold, window)
        raise ArgumentError, 'the threshold must be an Integer of 1 or more' unless threshold.is_a?(Integer) && threshold >= 1
        raise ArgumentError, 'the window must be an Integer of 1 or more seconds' unless window.is_a?(Integer) && window >= 1

        @dict = dict
        @threshold = threshold
        @window = window
      end

      # Counts the call and returns true, or answers 429 with Retry-After and
      # returns false above the threshold. Other requests than tools/call
      # pass uncounted. Arguments with a repeated name, or with a number that
      # a Float cannot hold, are answered with 400 and -32700.
      def check(principal, request)
        return true unless request.tool_call?

        begin
          arguments = request.arguments
          text = MCP.larger?(arguments, SORTED_MAX) ? JSON.generate([arguments]) : MCP.canonical_json(arguments)
        rescue Nginx::JSONError, JSON::GeneratorError
          return MCP.answer(400, PARSE_ERROR, 'Parse error')
        end
        n, reset = count(@dict, 'mcp-repeat:', @window, principal.to_s, request.name.to_s, text)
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
      # returned only to requests with the same token. In a location that
      # pins tools/list, call it after Pin#check.
      def serve(request, token)
        r = Nginx::Request.new
        store = r.store
        return false unless METHODS.include?(request.rpc_method) && !request.id.nil? && !request.retry?
        return false unless request.cursor.nil? || request.cursor.is_a?(String)

        # The server, the host, the path and the query of the request name the
        # MCP endpoint, whose answers differ from those of another endpoint
        # of the same nginx. One server {} block can serve several hosts:
        # $server_name is its first name, $host the one of the request, in
        # lower case. v.server_name would be Kernel#server_name, which is
        # "NGINX" for every server.
        v = Nginx::Var.new
        base = [@namespace, v.method_missing(:server_name).to_s, v.server_port.to_s, v.host.to_s, r.uri, v.args.to_s, request.rpc_method,
                request.protocol_version.to_s, MCP.canonical_json(request.cursor)].join("\0")
        public_key = 'mcp-cache:public:' + Digest::SHA256.hexdigest(base)
        token = token.to_s
        private_key = token.empty? ? nil : 'mcp-cache:private:' + Digest::SHA256.hexdigest(base + "\0" + Digest::SHA256.hexdigest(token))
        store[STORE_CACHE] = [@dict, public_key, private_key, @max_size]
        # A tools/list that Pin#check prepared skips the cache until the
        # pinning has read the last page of an answer of the backend, and
        # while it marks the backend as unread: the answer then reaches the
        # pinning.
        pin = store[STORE_PIN]
        if pin && !Pin.ready?(pin)
          store[STORE_CACHE_STATE] = 'miss'
          return false
        end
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
        json = MCP.ordered_json(rest)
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

    # The tools that each principal, tenant or profile may call: a Hash from
    # the name of each (a String) to an Array of the names of its tools.
    # Build it once per worker, not for each request.
    class Policy
      def initialize(tools)
        raise ArgumentError, 'the policy is a Hash from a name to an Array of tool names' unless tools.is_a?(Hash)

        @tools = {}
        tools.each do |name, list|
          unless list.is_a?(Array) && list.all? { |t| t.is_a?(String) }
            raise ArgumentError, "the tools of #{name} must be an Array of Strings"
          end

          allowed = {}
          list.each { |t| allowed[t] = true }
          @tools[name.to_s] = allowed
        end
      end

      # true when the policy lets name call the tool.
      def allow?(name, tool)
        allowed = @tools[name.to_s]
        !allowed.nil? && tool.is_a?(String) && allowed.key?(tool)
      end

      # For a tools/call, returns true when the policy lets name (the
      # principal, the tenant or the profile of the validated request) call
      # its tool, or answers 403 with the error -31006 and returns false.
      # Another request passes.
      def check(name, request)
        return true unless request.tool_call?
        return true if allow?(name, request.name)

        MCP.answer(403, TOOL_NOT_ALLOWED, 'The tool is not allowed')
      end
    end

    # The pinning of the tools of one backend. The answers of tools/list
    # that Nginx::MCP.read_response reads record the definition of each tool
    # in the shared dictionary `dict`: a SHA-256 of its name, title,
    # description, icons, inputSchema, outputSchema and annotations, as JSON
    # with the keys sorted, and its x-mcp-header marks. A tool whose
    # definition changes in a later answer is marked as stopped, and its
    # calls are refused; after an answer that cannot be read, those of every
    # tool of the backend are, until an answer is read. backend names the backend, and scope the set of
    # tools within it when the backend gives different sets to different
    # profiles or tenants: tool names are unique only within one server, and
    # the set may change with the authorization of the request. The records
    # of one backend (and scope) take up to max_size bytes of the zone. A tool
    # above that has none and cannot be called, and neither can a tool that the
    # backend adds after it, until max_size is larger. Declare the zone without
    # evict and with room for the max_size of every backend, so that no
    # record goes away while nginx runs; a restart of nginx empties it.
    class Pin
      DEFINITION = %w[name title description icons inputSchema outputSchema annotations].freeze
      DEFINITION_FOLDED = DEFINITION.map { |name| name.downcase }.freeze
      # The bytes of an entry of a shared dictionary besides its key and its
      # value.
      ENTRY_HEAD = 112
      # The longest name of a tool that gets a record, in bytes. MCP asks for
      # names of up to 128 characters.
      NAME_MAX = 1024
      # The largest body of a tools/list, in bytes. An error can have the text
      # of the request, in which JSON may take 6 bytes for one: a max_size of
      # the body reader of 256k has room for it.
      LIST_MAX = 32_768
      # The headers of a tools/list with which a client asks for a part of the
      # answer or for another charset than UTF-8. The transport of MCP has
      # none of them.
      LIST_HEADERS = %w[Range If-Range Accept-Charset].freeze
      # The most marks of a tool: each call compares every one. body_json_members
      # takes as many names.
      MARKS_MAX = 64
      # The most objects of a schema whose properties have marks: a call takes a
      # pass over its arguments for each.
      MARK_OBJECTS_MAX = 8
      # The most properties that lead to a mark: body_json reads its value with
      # the path params, arguments and theirs, which has at most 32 names.
      MARK_DEPTH_MAX = 30
      # The path of the arguments in the body of a tools/call
      ARGUMENTS = %w[params arguments].freeze
      # The characters of a token of RFC 9110 besides letters and digits.
      TCHAR = '!#$%&\'*+-.^_`|~'.freeze

      def initialize(dict, backend, scope = '', max_size = 262_144)
        raise ArgumentError, 'the backend must be a non-empty String' unless backend.is_a?(String) && !backend.empty?
        raise ArgumentError, 'the max_size must be an Integer of 1 or more bytes' unless max_size.is_a?(Integer) && max_size >= 1

        scope = scope.to_s
        @dict = dict
        @backend = backend
        @max_size = max_size
        # The lengths keep a backend and a scope apart from another pair
        # whose joined text is the same.
        @prefix = 'mcp-pin:' + backend.bytesize.to_s + ':' + backend + scope.bytesize.to_s + ':' + scope
      end

      # In an access handler, after the checks of the request and of the
      # policy: for a tools/list, prepares the body reader
      # (Nginx::MCP.read_response) to pin the tools of the answer, and
      # returns true. For a tools/call, returns true when the tool is pinned
      # and the headers Mcp-Param-* agree with its marks, or answers and
      # returns false:
      #
      # - 403 and -31007 when the backend is marked as unread, when the
      #   definition of the tool changed or is not valid, and when the tool
      #   is not in an answer of the backend that the pinning has read from
      #   its first page to its last;
      # - 400 and -32020 when no answer of tools/list of the backend has
      #   been read from its first page to its last since the records were
      #   emptied (the client then calls tools/list again and retries), and
      #   when a header Mcp-Param-* is missing or does not match the
      #   arguments.
      #
      # A tools/list is refused, with 400 or 413 and -32600, when its own
      # values could make the answer one that the body reader cannot read:
      # the calls of every client would then be refused until it reads the
      # next answer. For the same reason, it goes on without the headers of
      # LIST_HEADERS.
      #
      # nginx holds the answer of a tools/list back until the pinning has
      # compared it. Another request passes, and its answer goes on as it
      # comes, up to a list of tools in it: a client that finds the response of
      # its tools/list there would get definitions that were not compared.
      def check(request)
        if request.rpc_method == 'tools/list'
          return false unless Pin.check_list(request)

          r = Nginx::Request.new
          headers = r.headers_in
          LIST_HEADERS.each { |name| headers.delete(name) }
          r.store[STORE_PIN] = [@dict, @prefix, @backend, request.cursor.nil?, @max_size]
          Nginx::Filter::Body.hold
          return true
        end
        return false if request.tool_call? && !check_call(request)

        Nginx::Filter::Body.stop_at(*TOOLS_PATH)
        true
      end

      private

      # The checks of a tools/call.
      def check_call(request)
        dict = Nginx::SharedDict[@dict]
        if dict.get(@prefix + ':u') == 1
          return MCP.answer(403, TOOL_NOT_PINNED, 'The answer of tools/list of the backend could not be read')
        end

        name = request.name
        record = name.is_a?(String) && name.bytesize <= NAME_MAX ? dict.get(@prefix + ':t:' + name) : nil
        if record.nil?
          return MCP.answer(403, TOOL_NOT_PINNED, 'The backend does not list the tool') if dict.get(@prefix + ':l') == 1

          return MCP.answer(400, HEADER_MISMATCH, 'Header mismatch: the gateway has no definition of the tool; call tools/list')
        end
        return MCP.answer(403, TOOL_NOT_PINNED, 'The definition of the tool changed') if record[0] == 's'
        return MCP.answer(403, TOOL_NOT_PINNED, 'The definition of the tool is not valid') if record[0] == 'i'

        return true if record.bytesize <= 65

        Pin.check_params(request, Nginx.read_json(record.byteslice(65, record.bytesize - 65)))
      end

      # Checks the values of a tools/list that its answer can have: the id,
      # the progressToken of each notification of progress, and any other
      # value of the body in the text of an error. Returns true, or answers
      # and returns false.
      def self.check_list(request)
        r = Nginx::Request.new
        return refuse_list(413, "the body of a tools/list has up to #{LIST_MAX} bytes") if r.var.content_length.to_i > LIST_MAX
        return refuse_list(400, 'a tools/list needs an id') if request.id.nil?
        return refuse_list(400, 'the cursor is not a String') unless request.cursor.nil? || request.cursor.is_a?(String)

        token = request.progress_token
        return true if token.nil? || MCP::Request.id?(token)

        refuse_list(400, "the progressToken is not an Integer or a String of up to #{MCP::Request::ID_MAX} bytes")
      end

      def self.refuse_list(status, why)
        MCP.answer(status, INVALID_REQUEST, 'Invalid Request: ' + why)
      end

      # Compares each header Mcp-Param-NAME of marks (see .marks) with the value
      # of its property in the arguments, as MCP 2026-07-28 asks of a server
      # that reads the body: a value that is given needs its header, and a
      # missing or null value no header.
      def self.check_params(request, marks)
        # Requests of earlier revisions do not mirror the arguments.
        version = request.protocol_version
        return true unless version.is_a?(String) && version >= PROTOCOL_VERSION

        r = Nginx::Request.new
        headers = r.headers_in
        marks.each do |path, properties|
          begin
            values = r.body_json_members(path.empty? ? ARGUMENTS : ARGUMENTS + path, properties.values)
          rescue Nginx::JSONError
            what = properties.size == 1 ? 'the header Mcp-Param-' : 'one of the headers Mcp-Param-'
            return mismatch(what + properties.keys.join(', Mcp-Param-') + ' has a value in the body that cannot be read')
          end
          properties.each_key do |name|
            what = 'the header Mcp-Param-' + name
            value = values.shift
            header = headers['Mcp-Param-' + name]
            return mismatch(what + ' appears more than once') if header.is_a?(Array)
            if value.nil?
              return mismatch(what + ' has no value in the body') unless header.nil?

              next
            end
            return mismatch(what + ' is missing') if header.nil?

            header = MCP::Request.decode(header)
            return mismatch(what + ' does not match the body') unless header && Pin.same?(header, value)
          end
        end
        true
      end

      # true when the header value is the value of the arguments: a String
      # as it is, an Integer in decimal (also with a fraction of zeros, as
      # the specification asks to compare numbers), true or false in lower
      # case. A Float without a fraction is the Integer that the body writes as
      # 5.0 or 5e0, in the range that MCP gives an Integer: the Floats of
      # larger ones stand for more than one Integer. A value of another type
      # cannot have a header.
      def self.same?(header, value)
        case value
        when String then header == value
        when Integer
          # As text: a Float has fewer digits than an Integer can have, and
          # to_f reads a number up to the first character that is none.
          whole, zeros, rest = header.split('.', 3)
          return header == value.to_s if zeros.nil?

          rest.nil? && !zeros.empty? && zeros.delete('0').empty? && (whole == value.to_s || (value == 0 && whole == '-0'))
        when Float
          # nothing but false for Infinity and NaN, which to_i refuses
          value.abs < 9_007_199_254_740_992 && value == value.to_i && same?(header, value.to_i)
        when true, false then header == value.to_s
        else false
        end
      end

      def self.mismatch(why)
        MCP.answer(400, HEADER_MISMATCH, 'Header mismatch: ' + why)
      end

      # true when a tools/list of the pinning may be answered from a cache:
      # an answer has been read from its first page to its last, and the
      # backend is not marked as unread.
      def self.ready?(state)
        dict_name, prefix, = state
        dict = Nginx::SharedDict[dict_name]
        dict.get(prefix + ':u') != 1 && dict.get(prefix + ':l') == 1
      end

      # Reads the results of an answer of tools/list with a status of success
      # (state from #check): compares every tool that they have with its
      # record, and marks the backend as unread when unread names what could
      # not be read, or when a list or a tool cannot be read. Returns true
      # when it read a list and nothing was left, nil when it marked the
      # backend, and false for an answer without a list of tools, such as an
      # error, which changes no record.
      def self.read(state, results, unread)
        # Without room, the backend has no record, and gets no call.
        room = Pin.reserve(state)
        lists = []
        results.each do |result|
          case Pin.tools(result)
          when Array
            lists << result
            unread ||= 'a tool has no name' if room && !Pin.record(state, result['tools'])
          when false
            unread ||= 'its tools are no list'
          end
        end
        if unread
          Pin.unread(state, unread)
          return nil
        end
        return false unless room

        lists.each { |result| Pin.complete(state, result) }
        !lists.empty?
      end

      # The entries of a backend besides the records of its tools: ":u" (the
      # last answer could not be read), ":f" and ":l" (see complete), each 0
      # or 1, ":o", the max_size at which a tool got no record (see add), and
      # ":n", the bytes that the records take. They are made before
      # the first record. After that no change of the backend needs room: a
      # mark is written in place, and a stopped tool is a change of one byte
      # of its record. Returns false when the zone has no room for them: the
      # backend then has no record, and its calls are refused.
      def self.reserve(state)
        dict_name, prefix, backend = state
        dict = Nginx::SharedDict[dict_name]
        return true unless dict.get(prefix + ':n').nil?

        [':u', ':f', ':l', ':o', ':n'].each { |mark| dict.incr(prefix + mark, 0) }
        true
      rescue Nginx::SharedDict::FullError => e
        Nginx.log Nginx::LOG_ERR, "Nginx::MCP::Pin: the tools of the backend #{backend} have no record: #{e.message}, make the zone larger; its tools/call requests are refused"
        false
      end

      # Writes the record of a tool that has none. Returns true; false when
      # another worker, which read the tool at the same time, has written its
      # record, with which the definition is then compared; or why the tool gets
      # no record: the records of the backend would take more than max_size, so
      # that one backend does not take the room of the others, or the zone is
      # full.
      #
      # The definition of a tool without a record has nothing to be compared
      # with, also when a later one of the same name would have room. So from
      # the first tool that gets no record on, no tool of the backend gets one,
      # until max_size is larger than the one in the mark ":o" (see record). Of
      # two workers with one tool, one sets the mark and then looks for the
      # record of the other, which writes its record and then looks for the
      # mark: one of them finds what the other wrote.
      #
      # A record counts after it is written, so that the records of tools that
      # fit are never found to take more than max_size.
      def self.add(dict, prefix, key, record, max_size)
        # as the slab allocator of nginx rounds the size of an entry
        size = 128
        size *= 2 while size < ENTRY_HEAD + key.bytesize + record.bytesize
        taken = prefix + ':n'
        full = prefix + ':o'
        begin
          if dict.incr(taken, 0) + size <= max_size
            return false unless dict.add(key, record)

            fits = dict.incr(taken, size) <= max_size
            return true if fits && dict.get(full).to_i < max_size

            dict.set(full, max_size) unless fits
            dict.delete(key)
            dict.incr(taken, -size)
          elsif dict.get(key).nil?
            dict.set(full, max_size)
          end
          why = "the records of the backend would take more than its max_size of #{max_size} bytes, give Nginx::MCP::Pin.new a larger one"
        rescue Nginx::SharedDict::FullError => e
          dict.set(full, max_size)
          why = e.message + ', make the zone larger'
        end
        dict.get(key).nil? ? why : false
      end

      # The list of tools of a result; nil when it has none, and false when a
      # client could find a list there that the gateway does not read.
      def self.tools(result)
        return result.is_a?(Array) ? false : nil unless result.is_a?(Hash)
        return false if MCP.case_variant?(result, 'tools')

        tools = result['tools']
        tools.nil? || tools.is_a?(Array) ? tools : false
      end

      # Compares each tool with its record, or records it. Returns false when
      # one of them has no name to find its record with.
      def self.record(state, tools)
        dict_name, prefix, backend, _first, max_size = state
        dict = Nginx::SharedDict[dict_name]
        named = true
        # After a tool that got no record at this max_size, no other one gets
        # one (see add). The log has the first answer with such a tool.
        closed = dict.get(prefix + ':o').to_i >= max_size
        left_out = 0
        why = nil
        tools.each do |tool|
          definition = tool.is_a?(Hash) && tool['name'].is_a?(String) ? Pin.definition(tool) : nil
          if definition.nil?
            named = false
            next
          end

          name = tool['name']
          if name.bytesize > NAME_MAX
            # #check finds no record of it and refuses its calls.
            Nginx.log Nginx::LOG_WARN, "Nginx::MCP::Pin: a tool of the backend #{backend} has a name of #{name.bytesize} bytes; its calls are refused"
            next
          end
          digest = Pin.digest(definition)
          key = prefix + ':t:' + name
          record = dict.get(key)
          if record.nil? && closed
            left_out += 1
          elsif record.nil?
            marks = digest && Pin.marks(tool['inputSchema'], [], [], {})
            # A client excludes a tool with a mark that is not valid
            # (Streamable HTTP, "Schema Extension"), so the gateway refuses
            # its calls.
            text = marks.nil? ? 'i' + digest.to_s : 'p' + digest + (marks.empty? ? '' : MCP.canonical_json(marks))
            added = Pin.add(dict, prefix, key, text, max_size)
            if added.is_a?(String)
              closed = true
              left_out += 1
              why = added
            elsif !added
              # compared below, as a record from an earlier answer is
              record = dict.get(key)
            elsif digest.nil?
              Nginx.log Nginx::LOG_WARN, "Nginx::MCP::Pin: the definition of the tool #{Pin.quoted(name)} of the backend #{backend} cannot be read; its calls are refused"
            elsif marks.nil?
              Nginx.log Nginx::LOG_WARN, "Nginx::MCP::Pin: the tool #{Pin.quoted(name)} of the backend #{backend} has an x-mcp-header mark that is not valid; its calls are refused"
            end
          end
          if record && record[0] == 'p' && record.byteslice(1, 64) != digest
            dict.set(key, 's' + record.byteslice(1, record.bytesize - 1))
            Nginx.log Nginx::LOG_WARN, "Nginx::MCP::Pin: the definition of the tool #{Pin.quoted(name)} of the backend #{backend} changed; its calls are refused"
          end
        end
        if why
          Nginx.log Nginx::LOG_ERR, "Nginx::MCP::Pin: #{left_out} tools of the backend #{backend} have no record: #{why}; until then, the calls of every tool of the backend without a record are refused"
        end
        named
      end

      # The name of a tool for the error log, as JSON: the server chooses it,
      # and a line end in it would start another line of the log.
      def self.quoted(name)
        text = JSON.generate(name)
        text.size > 200 ? text[0, 200] + '...' : text
      end

      # The digest of the definition of a tool, or nil for one that cannot be
      # read: JSON.generate refuses a number that a Float does not hold, and a
      # nesting can be deeper than the stack of calls, whose error is no
      # StandardError.
      def self.digest(definition)
        Digest::SHA256.hexdigest(MCP.canonical_json(definition))
      rescue Exception # rubocop:disable Lint/RescueException
        nil
      end

      # The members of a tool that its digest covers: those of DEFINITION, and
      # any whose name differs from one of them only in case, which a client
      # that ignores the case of names takes for it; nil for a tool that also
      # has its name in another case.
      def self.definition(tool)
        others = tool.keys - DEFINITION
        return tool if others.empty?

        definition = tool.dup
        others.each do |name|
          folded = MCP.fold(name)
          return nil if folded == 'name'

          definition.delete(name) unless DEFINITION_FOLDED.include?(folded)
        end
        definition
      end

      # Notes that a page of tools/list was read. The mark of a whole answer
      # (":l") needs its first page (a request without a cursor, ":f") and its
      # last page (no nextCursor): a last page read alone after the records
      # were emptied does not show every tool of the backend.
      def self.complete(state, result)
        dict_name, prefix, _backend, first = state
        dict = Nginx::SharedDict[dict_name]
        dict.set(prefix + ':u', 0)
        dict.set(prefix + ':f', 1) if first
        cursor = result['nextCursor']
        dict.set(prefix + ':l', 1) if (cursor.nil? || cursor == '') && (first || dict.get(prefix + ':f') == 1)
      end

      # Marks the backend as unread: its tools/call requests are refused
      # until an answer of tools/list is read. The reason goes to the error
      # log, as the configuration has to be corrected. Returns false.
      def self.unread(state, reason)
        dict_name, prefix, backend = state
        Nginx.log Nginx::LOG_ERR, "Nginx::MCP::Pin: the answer of tools/list of the backend #{backend} cannot be read: #{reason}; its tools/call requests are refused until an answer is read"
        Nginx::SharedDict[dict_name].set(prefix + ':u', 1)
        false
      rescue Nginx::SharedDict::FullError => e
        # Only a backend without a record has no such mark yet (see reserve).
        Nginx.log Nginx::LOG_ERR, "Nginx::MCP::Pin: the backend #{backend} has no record and cannot get one (#{e.message})"
        false
      end

      # The x-mcp-header marks of an inputSchema: for each object whose
      # properties have some, the path of the object in the arguments and a
      # Hash of the names of its marks to those of their properties. The marks
      # are reached through properties only, as the specification allows. nil
      # when a mark is not valid: not a token of RFC 9110, the same as another
      # mark in another case (seen has them), on a property whose type names
      # another type than integer, string, boolean and null (a property without
      # a type is accepted; a call whose value is not of those types then gets
      # -32020), more than MARK_DEPTH_MAX properties deep, after MARKS_MAX
      # others, or after those of MARK_OBJECTS_MAX other objects.
      def self.marks(schema, path, out, seen)
        properties = schema.is_a?(Hash) ? schema['properties'] : nil
        return out unless properties.is_a?(Hash)

        names = nil
        properties.each do |key, property|
          next unless property.is_a?(Hash)

          if property.key?('x-mcp-header')
            mark = property['x-mcp-header']
            return nil unless mark.is_a?(String) && !mark.empty? && Pin.token?(mark)
            return nil unless Pin.primitive?(property['type']) && path.size < MARK_DEPTH_MAX

            folded = mark.downcase
            return nil if seen.size == MARKS_MAX || seen.key?(folded)

            seen[folded] = true
            if names.nil?
              return nil if out.size == MARK_OBJECTS_MAX

              names = {}
              out << [path, names]
            end
            names[mark] = key
          end
          return nil if Pin.marks(property, path + [key], out, seen).nil?
        end
        out
      end

      # true for the type of a property that a mark may be on: integer,
      # string or boolean, also with null, or no type.
      def self.primitive?(type)
        types = type.is_a?(Array) ? type : [type]
        named = types.reject { |t| t.nil? || t == 'null' }
        return type.nil? if named.empty?

        named.size == 1 && %w[integer string boolean].include?(named[0])
      end

      # true for a token of RFC 9110 (the characters of a header name).
      def self.token?(name)
        name.bytes.all? do |b|
          (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || TCHAR.include?(b.chr)
        end
      end
    end
  end
end
