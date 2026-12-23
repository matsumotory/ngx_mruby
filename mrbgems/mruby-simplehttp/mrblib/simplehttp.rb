class SimpleHttp
  DEFAULTPORT = 80
  DEFAULTHTTPSPORT = 443
  HTTP_VERSION = "HTTP/1.0"
  DEFAULT_ACCEPT = "*/*"
  SEP = "\r\n"
  READ_BUF_SIZE = ENV['READ_BUF_SIZE'] || ENV['BUF_SIZE'] || 4096
  WRITE_BUF_SIZE = ENV['WRITE_BUF_SIZE'] || ENV['BUF_SIZE'] || 4096
  def unix_socket_class_exist?
      c = Object.const_get("UNIXSocket")
      c.is_a?(Class)
  rescue
    return false
  end

  def socket_class_exist?
      c = Object.const_get("TCPSocket")
      c.is_a?(Class)
  rescue
      return false
  end

  def uv_module_exist?
      c = Object.const_get("UV")
      c.is_a?(Module)
  rescue
      return false
  end

  # True when this build has PolarSSL::SSL, the TLS client. The nginx build
  # does (it is carried out with the OpenSSL that nginx links); a build with no
  # OpenSSL, such as the standalone test build, does not.
  def tls_module_exist?
      c = Object.const_get("PolarSSL").const_get("SSL")
      c.is_a?(Class)
  rescue
      return false
  end

  # opts holds the TLS options of an https request:
  #   :verify   => false turns the certificate check off for this request
  #                (the chain and host name are checked by default);
  #   :ca_file  => a PEM file of trusted CA certificates;
  #   :ca_path  => a directory of trusted CA certificates.
  def initialize(scheme, address, port = nil, opts = {})

    @uri = {}
    @ssl_options = opts || {}
    # Normalize the scheme so an uppercase "HTTPS" cannot fall through to a
    # plaintext request, and reject a scheme this client does not speak.
    scheme = scheme.to_s.downcase
    unless ["http", "https", "unix"].include?(scheme)
      raise "SimpleHttp: unsupported scheme #{scheme.inspect} (only http, https and unix)"
    end
    if scheme == 'unix'
      raise "UNIXSocket class not found" unless unix_socket_class_exist?
      @uri[:scheme] = scheme
      @uri[:file] = address
      return self
    end

    @use_socket = false
    @use_uv = false

    if socket_class_exist?
      @use_socket = true
    end

    if uv_module_exist?
      @use_uv = true
    end

    if @use_socket
      # nothing
    elsif @use_uv
      # A UV connection carries no TLS: refuse https here instead of writing
      # the request in the clear, as the TCPSocket branch does without
      # PolarSSL::SSL.
      if scheme == "https"
        raise "SimpleHttp: an https request needs TCPSocket, which this build does not include (the UV connection has no TLS)"
      end
      ip = ""
      UV::getaddrinfo(address, "http", ai_family: :ipv4) do |x, info|
        if info
          ip = info.addr
        end
      end
      UV::run()
      @uri[:ip] = ip
    else
      raise "Not found Socket Class or UV Module"
    end
    @uri[:scheme] = scheme
    @uri[:address] = address
    if scheme == "https"
      @uri[:port] = port ? port.to_i : DEFAULTHTTPSPORT
    else
      @uri[:port] = port ? port.to_i : DEFAULTPORT
    end
    self
  end

  def address; @uri[:address]; end
  def port; @uri[:port]; end

  def get(path = "/", req = nil, &b)
    request("GET", path, req, &b)
  end

  def post(path = "/", req = nil, &b)
    request("POST", path, req)
  end

  def put(path = "/", req = nil, &b)
    request("PUT", path, req)
  end

  # private
  def request(method, path, req, &b)
    @uri[:path] = path
    if @uri[:path].nil?
      @uri[:path] = "/"
    elsif @uri[:path][0] != "/"
      @uri[:path] = "/" + @uri[:path]
    end
    request_header = create_request_header(method.upcase.to_s, req)
    response_text = send_request(request_header, method.upcase.to_s, &b)
    SimpleHttpResponse.new(response_text)
  end

  def send_request(request_header, method = "GET")
    response_text = ""
    if @uri[:scheme] == "unix"
        socket = UNIXSocket.open(@uri[:file])
        socket.write(request_header)
        while (t = socket.read(READ_BUF_SIZE.to_i))
          if block_given?
            yield t
            next
          end
          response_text << t
        end
        socket.close

    elsif @use_socket
      socket = TCPSocket.new(@uri[:address], @uri[:port])
      if @uri[:scheme] == "https"
        unless tls_module_exist?
          socket.close
          raise "SimpleHttp: an https request needs PolarSSL::SSL, which this build does not include"
        end
        # The socket and the TLS state are released also when a step raises
        # (a certificate that does not verify fails the handshake), so a
        # failed request does not leave its connection open.
        ssl = nil
        begin
          entropy = PolarSSL::Entropy.new
          ctr_drbg = PolarSSL::CtrDrbg.new entropy
          ssl = PolarSSL::SSL.new
          ssl.set_endpoint PolarSSL::SSL::SSL_IS_CLIENT
          if @ssl_options[:verify] == false
            ssl.set_authmode PolarSSL::SSL::SSL_VERIFY_NONE
          end
          ssl.set_ca_file @ssl_options[:ca_file] if @ssl_options[:ca_file]
          ssl.set_ca_path @ssl_options[:ca_path] if @ssl_options[:ca_path]
          ssl.set_hostname @uri[:address]
          ssl.set_rng ctr_drbg
          ssl.set_socket socket
          ssl.handshake
          slice_by_buffer_size(request_header).each do |str|
            ssl.write str
          end
          while chunk = ssl.read(READ_BUF_SIZE.to_i)
            if block_given?
              yield chunk
              next
            end

            response_text << chunk
          end
          ssl.close_notify
        ensure
          ssl.close if ssl
          socket.close unless socket.closed?
        end
        check_response_complete(response_text, method) unless block_given?
      else
        slice_by_buffer_size(request_header).each do |str|
          socket.write str
        end
        while (t = socket.read(READ_BUF_SIZE.to_i))
          if block_given?
            yield t
            next
          end

          response_text << t
        end
        socket.close
      end
    elsif @use_uv
      socket = UV::TCP.new()
      socket.connect(UV.ip4_addr(@uri[:ip].sin_addr, @uri[:port])) do |x|
        if x == 0
          socket.write(request_header) do |x|
            socket.read_start do |b|
              if block_given?
                yield b.to_s
                next
              end

              response_text << b.to_s
            end
          end
        else
          socket.close()
        end
      end
      UV::run()
    else
      raise "Not found Socket Class or UV Module"
    end
    response_text
  end

  def create_request_header(method, req)
    req = {}  unless req
    str = ""
    body   = ""
    str << request_line(sprintf("%s %s %s", method, @uri[:path], HTTP_VERSION))
    header = {}
    req.each do |key,value|
      if ! header[key.capitalize].nil?
        if header[key.capitalize].kind_of?(Array)
          header[key.capitalize] << value
        else
          header[key.capitalize] = [header[key.capitalize], value]
        end
      else
        header[key.capitalize] = value
      end
    end
    header["Host"] = @uri[:address]  unless header.keys.include?("Host")
    header["Accept"] = DEFAULT_ACCEPT  unless header.keys.include?("Accept")
    header["Connection"] = "close"
    if header["Body"]
      body = header["Body"]
      header.delete("Body")
    end
    if ["POST", "PUT"].include?(method) && (not header.keys.include?("content-length".capitalize))
        header["Content-Length"] = (body || '').length
    end
    header.keys.sort.each do |key|
      str << request_line(sprintf("%s: %s", key, header[key]))
    end
    str + SEP + body
  end

  # One line of the request header, which ends at its SEP. A CR, an LF or a NUL
  # has no place in it.
  def request_line(line)
    if line.include?("\r") || line.include?("\n") || line.include?("\0")
      raise ArgumentError, "a CR, an LF or a NUL in the method, the path or a header of the request"
    end
    line + SEP
  end

  def slice_by_buffer_size(str, buffer_size = WRITE_BUF_SIZE)
    (1..(str.size / buffer_size + 1)).map do |i|
      str[((i - 1) * buffer_size)...(i * buffer_size)]
    end
  end

  # Raise when an https response read without a block is not whole, so that a
  # connection cut in the middle is not returned as a complete response:
  #   - the response is empty, or ends before the blank line after its header;
  #   - its Content-Length values disagree, or one is not a number;
  #   - its body is shorter than its Content-Length.
  # A HEAD response and the bodiless statuses (1xx, 204, 304) are not checked
  # for a body. A response with Transfer-Encoding is not checked against its
  # Content-Length, which it overrides, and a response with neither ends where
  # the connection ends, so its body is not checked either.
  def check_response_complete(response_text, method)
    text = response_text.to_s
    if text.empty?
      raise "SimpleHttp: the https response is empty; the connection was closed before a response"
    end
    unless text.include?(SEP + SEP)
      raise "SimpleHttp: the https response ended inside its header; the connection was cut before " \
            "the header ended"
    end
    return if method == "HEAD"
    header, body = text.split(SEP + SEP, 2)
    lines = header.split(SEP)
    status_line = lines.first.to_s
    if status_line.include?("HTTP/1")
      code = status_line.split(" ", 3)[1].to_i
      return if code < 200 || code == 204 || code == 304
    end
    lengths = []
    transfer_encoding = false
    lines[1..-1].to_a.each do |line|
      name, value = line.split(":", 2)
      next if value.nil?
      case name.strip.downcase
      when "content-length"
        value.split(",").each { |v| lengths << v.strip }
      when "transfer-encoding"
        transfer_encoding = true
      end
    end
    return if transfer_encoding || lengths.empty?
    digits = lengths.all? { |v| !v.empty? && v.bytes.all? { |c| c >= 48 && c <= 57 } }
    unless digits && lengths.map { |v| v.to_i }.uniq.size == 1
      raise "SimpleHttp: the https response has a Content-Length that is not one number " \
            "(#{lengths.join(', ')})"
    end
    length = lengths.first.to_i
    if body.to_s.bytesize < length
      raise "SimpleHttp: the https response body (#{body.to_s.bytesize} bytes) is shorter than " \
            "its Content-Length (#{length}); the connection was cut before the body ended"
    end
  end

  class SimpleHttpResponse
    SEP = SimpleHttp::SEP
    # The keys of #[] that are not names of headers
    PARTS = ["header", "body", "status", "code"]
    def initialize(response_text)
      @response = {}
      @headers = {}
      if response_text.empty?
        @response["header"] = nil
      elsif response_text.include?(SEP + SEP)
        @response["header"], @response["body"] = response_text.split(SEP + SEP, 2)
      else
        @response["header"] = response_text
      end
      parse_header
      self
    end

    def [](key); @response[key]; end
    def []=(key, value);  @response[key] = value; end

    def header; @response['header']; end
    def headers; @headers; end
    def body; @response['body']; end
    def status; @response['status']; end
    def code; @response['code']; end
    def date; @response['date']; end
    def content_type; @response['content-type']; end
    def content_length; @response['content-length']; end

    def each(&block)
      if block
        @response.each do |k,v| block.call(k,v) end
      end
    end
    def each_name(&block)
      if block
        @response.each do |k,v| block.call(k) end
      end
    end

    # private
    def parse_header
      return unless @response["header"]
      h = @response["header"].split(SEP)
      if h[0].to_s.include?("HTTP/1")
        @response["status"] = h[0].split(" ", 2).last
        @response["code"]   = h[0].split(" ", 3)[1].to_i
      end
      h.each do |line|
        next unless line.include?(": ")
        name, value = line.split(": ")
        next if name.to_s.empty?
        name = name.downcase
        if @headers[name].nil?
          @headers[name] = value
        elsif @headers[name].kind_of?(Array)
          @headers[name] << value
        else
          @headers[name] = [@headers[name], value]
        end
        # A header of the same name does not replace a part of the response
        @response[name] = @headers[name] unless PARTS.include?(name)
      end
    end
  end
end
