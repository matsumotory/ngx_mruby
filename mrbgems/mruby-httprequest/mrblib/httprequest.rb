class HttpRequest

  # opts holds the TLS options of an https request and is passed to SimpleHttp:
  #   :verify  => false turns the certificate check off (the chain and host
  #               name are checked by default);
  #   :ca_file => a PEM file of trusted CA certificates;
  #   :ca_path => a directory of trusted CA certificates.
  def initialize(opts = {})
    @ssl_options = opts || {}
  end

  def get(url, body = nil, headers = {}, &b)
    request("GET", url, body, headers, &b)
  end

  def head(url, headers = {}, &b)
    request("HEAD", url, nil, headers, &b)
  end

  def post(url, body = nil, headers = {}, &b)
    request("POST", url, body, headers, &b)
  end

  def put(url, body = nil, headers = {}, &b)
    request("PUT", url, body, headers, &b)
  end

  def delete(url, headers = {}, &b)
    request("DELETE", url, nil, headers, &b)
  end

  def request(method, url, body, headers, &b)
    parser = HTTP::Parser.new()
    url = parser.parse_url(url)
    request = create_http_request(method, body, headers)
    host = url.host.to_sym.to_s
    if url.query
        request_uri = url.path + "?" + url.query
    else
        request_uri = url.path
    end
    SimpleHttp.new(url.schema, host, url.port, @ssl_options || {}).request(method, request_uri, request, &b)
  end

  def encode_parameters(params, delimiter = '&', quote = nil)
    if params.is_a?(Hash)
      params = params.map do |key, value|
        sprintf("%s=%s%s%s", escape(key), quote, escape(value), quote)
      end
    else
      params = params.map { |value| escape(value) }
    end
    delimiter ? params.join(delimiter) : params
  end

  def create_http_request(method, body, headers)
    method = method.upcase.to_s
    request = {}
    request = headers
    if method == "POST" || method == "PUT" || method == "GET"
      #if request["Content-Type"]
      #  request["Content-Type"] = 'application/x-www-form-urlencoded'
      #end
      if body
        request["body"] = body.is_a?(Hash) ? encode_parameters(body) : body.to_s
        request["Content-Length"] = (request["body"] || '').length
      end
    end
    request
  end

  def escape(str)
    # encode writes a space as "+", and a "+" as "%2B"
    HTTP::URL.encode(str.to_s).gsub("+", "%20")
  end
end
