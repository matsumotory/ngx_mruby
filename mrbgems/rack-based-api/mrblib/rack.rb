module Kernel
  module Rack
    Server = get_server_class

    class Logger
      def fatal(message = nil, &block)
        add Server::LOG_EMERG, message, &block
      end
      def error(message = nil, &block)
        add Server::LOG_ERR, message, &block
      end
      def warn(message = nil, &block)
        add Server::LOG_WARN, message, &block
      end
      def info(message = nil, &block)
        add Server::LOG_INFO, message, &block
      end
      def debug(message = nil, &block)
        add Server::LOG_DEBUG, message, &block
      end

      # apache httpd/nginx specific 
      def emerg(message = nil, &block)
        add Server::LOG_EMERG, message, &block
      end
      def alert(message = nil, &block)
        add Server::LOG_ALERT, message, &block
      end
      def crit(message = nil, &block) 
        add Server::LOG_CRIT, message, &block
      end
      def notice(message = nil, &block) 
        add Server::LOG_NOTICE, message, &block
      end

      private

      def add(severity, message = nil)
        message = yield if message.nil? && block_given?
        Server.log severity, message
      end

    end

    class LazyStringIO
      # Avoid naming conflicts with Kernel methods introduced by mruby-io
      [
        :gets,
        :getc,
      ].each do |m|
        undef_method m if Kernel.respond_to?(m)
      end

      def initialize(proc)
        @proc = proc
        @stringio = nil
      end
      def method_missing(sym, *args, &block)
        @stringio = StringIO.new(@proc.call) if @stringio.nil?
        @stringio.send sym, *args, &block
      end
    end

    # The body of the request as a String, for a request of any method. nginx
    # gives a script only a body that it has read and keeps in memory. A body
    # that the script cannot get is an exception when the application reads
    # rack.input, so that it does not look like an empty one.
    def self.request_body r
      v = r.var
      body = v.request_body
      return body unless body.nil?
      if v.request_body_file
        raise "rack.input: the request body is larger than client_body_buffer_size, and nginx keeps it in a file"
      end

      # Once nginx has read the body, $content_length is the length of a
      # chunked body as well.
      length = v.content_length
      return "" if length == "0"
      # Over HTTP/2 and HTTP/3, nothing says that there is a body when nginx
      # has not read it and the client sent no Content-Length.
      unknown = r.protocol.to_s.start_with?("HTTP/2", "HTTP/3") && ["POST", "PUT", "PATCH"].include?(r.method)
      if length || r.headers_in["Transfer-Encoding"] || unknown
        raise "rack.input: nginx has not read the request body (mruby_enable_read_request_body on)"
      end
      ""
    end

    # Adds the request headers to env. The headers of one name are one value,
    # as RFC 3875 (4.1.18) asks and as the $http_ variables of nginx have it.
    def self.add_headers env, headers
      list = headers.__list
      i = 0
      while i < list.size
        k = list[i].upcase.gsub('-', '_')
        v = list[i + 1]
        i += 2
        # also X-Name and X_Name, with underscores_in_headers on
        if env.key?("HTTP_#{k}")
          env["HTTP_#{k}"] << (k == 'COOKIE' ? '; ' : ', ') << v
          next
        end
        env["HTTP_#{k}"] = v
        # Rack spec doesn't allow env contains HTTP_CONTENT_TYPE or HTTP_CONTENT_LENGTH,
        # but don't want to break backward compatibility.
        env[k] = v if k == 'CONTENT_TYPE' || k == 'CONTENT_LENGTH'
      end
    end

    def self.build_env r, c
      env = {
        "REQUEST_METHOD"    => r.method,
        "SCRIPT_NAME"       => "",
        "PATH_INFO"         => r.uri,
        "REQUEST_URI"       => r.unparsed_uri,
        "QUERY_STRING"      => r.args,
        "SERVER_NAME"       => r.hostname,
        "SERVER_ADDR"       => c.local_ip,
        "SERVER_PORT"       => c.local_port.to_s,
        "REMOTE_ADDR"       => c.remote_ip,
        "REMOTE_PORT"       => c.remote_port.to_s,
        "rack.url_scheme"   => r.scheme,
        "rack.multithread"  => false,
        "rack.multiprocess" => true,
        "rack.run_once"     => false,
        "rack.hijack?"      => false,
        "rack.logger"       => Logger.new,
        "rack.input"       => LazyStringIO.new(lambda { request_body r }),
        "server.name"       => server_name,
        "server.version"    => Server.server_version,
      }

      add_headers env, r.headers_in
      env
    end

    def self.build_response r, res
      return if res.nil?

      if res[1].kind_of?(Hash)
        res[1].each { |k, v| r.headers_out[k] = v }
      elsif res[1].kind_of?(Array)
        res[1].each { |ary| 
          raise TypeError, "response headers arg type must be Array of Array or Hash" unless ary.kind_of?(Array)
          r.headers_out[ary[0]] = ary[1] 
        }
      else
        raise TypeError, "response headers arg type must be Array of Array or Hash"
      end
      if res[2].kind_of?(Array)
        res[2].each { |b| Server.rputs b.to_s }
      else
        raise TypeError, "response body arg type must be Array"
      end
      Server.return res[0].to_i if res[0]
    end
  end

  def run obj
    server = get_server_class
    # Keeps Kernel::Server, which application code can also reach as a
    # top-level Server, defined after run, as the former `Server = ...` in
    # this method did on mruby 3.3. The methods of Kernel::Rack do not need
    # it: they find Kernel::Rack::Server. mruby 4.x (like CRuby) rejects a
    # constant assignment inside a method at parse time, hence const_set.
    Kernel.const_set(:Server, server)
    r = server::Request.new
    c = server::Connection.new

    env = Kernel::Rack.build_env r, c
    res = obj.call env
    Kernel::Rack.build_response r, res
  end
end
