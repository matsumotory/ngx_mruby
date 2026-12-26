class Nginx
  class Request
    def scheme
      var.scheme
    end

    def document_root
      Nginx::Server.new.document_root
    end

    def read_body
      # NOP. Just for backward compatibility.
      Nginx::OK
    end

    def body
      get_body
    end

    def uri_args
      args_to_hash(args)
    end

    def uri_args=(params)
      raise ArgumentError unless params.is_a?(Hash)

      self.args = params.map { |k, v| "#{k}=#{v}" }.join('&')
    end

    def post_args
      args_to_hash(body)
    end

    private

    # An argument without "=" has the value "", and the last one of a name
    # counts. Nothing is decoded.
    def args_to_hash(args)
      hash = {}
      args.split('&').each do |arg|
        name, value = arg.split('=', 2)
        hash[name] = value || '' if name
      end
      hash
    end
  end

  class Headers_in
    def user_agent
      self['User-Agent']
    end
  end

  def self.var
    Var.new
  end

  # Utils.escape is in src/utils.c.
  class Utils
    class << self
      def encode_parameters(params, delimiter = '&', quote = nil)
        params = if params.is_a?(Hash)
                   params.map do |key, value|
                     format('%s=%s%s%s', escape(key), quote, escape(value), quote)
                   end
                 else
                   params.map { |value| escape(value) }
                 end
        delimiter ? params.join(delimiter) : params
      end
    end
  end

  # Each wait below arms its timer or posts its subrequest, then calls
  # Fiber.yield. Fiber.yield raises FiberError in a block that a method
  # written in C calls; the wait has not begun then, and __abandon_wait
  # deletes its timer and stops waiting for its subrequest, so that only a
  # wait that began resumes the handler.
  class Stream
    class Async
      class << self
        def sleep(*args)
          __sleep(*args)
          begin
            Fiber.yield
          rescue FiberError => e
            __abandon_wait
            raise e
          end
        end
      end
    end
  end

  class Async
    class << self
      def sleep(*args)
        __sleep(*args)
        begin
          Fiber.yield
        rescue FiberError => e
          __abandon_wait
          raise e
        end
      end
    end

    class HTTP
      class << self
        # sub_request(location, query = nil, method: nil, body: nil, headers: nil)
        #
        # The options are the last positional Hash, not keyword arguments: a
        # method with keyword arguments gets a new Hash from mruby on every
        # call that passes none. A Hash in the place of the query that has the
        # key :method, :body or :headers is the options, and any other Hash is
        # the query, also one written without braces.
        def sub_request(location, query_param = nil, options = nil)
          if query_param.is_a?(Hash)
            if options.nil? && (query_param.key?(:method) || query_param.key?(:body) || query_param.key?(:headers))
              options = query_param
              query_param = nil
            else
              query_param = ::Nginx::Utils.encode_parameters(query_param)
            end
          elsif !query_param.is_a?(String)
            query_param = nil
          end

          if options.nil?
            __sub_request(location, query_param)
          else
            __sub_request_with_options(location, query_param, options)
          end
          begin
            Fiber.yield
          rescue FiberError => e
            ::Nginx::Async.__abandon_wait
            raise e
          end
        end

        # Posts the subrequest of a call with options. An empty Hash states
        # nothing, so that call is one without options.
        def __sub_request_with_options(location, query_param, options)
          raise ArgumentError, "the options of Nginx::Async::HTTP.sub_request are a Hash, not #{options.class}" unless options.is_a?(Hash)

          options.each_key do |name|
            next if name == :method || name == :body || name == :headers

            # An mruby_set handler gets the RuntimeError of the call: this Hash
            # is a query on v2, where the call can refuse the request.
            __check_sub_request
            raise ArgumentError, "#{name.inspect} is not an option of Nginx::Async::HTTP.sub_request, which takes method:, body: and headers:; give a query with such a name as a String or with String keys"
          end

          if options.empty?
            __sub_request(location, query_param)
          else
            __sub_request(location, query_param, options[:method], options[:body], options[:headers])
          end
        end
      end

      class Response
        attr_reader :body, :headers, :status

        # Whether another location answered than the one that sub_request asked
        # for, because of an X-Accel-Redirect of the service, for example. It is
        # for Nginx::Signature::RemoteKeys, and no part of the documented API.
        def __moved?
          @moved == true
        end
      end
    end
  end
end

module Kernel
  def get_server_class
    Nginx
  end
end

# Kernel#rand, Array#shuffle and #sample take their numbers from one
# generator, which gets its seed when nginx opens the mrb_state. nginx forks
# the workers after that and gives each of them another seed at its start
# (src/http/ngx_http_mruby_random.h), except when the script has chosen one.
if Object.const_defined?(:Random)
  class Random
    class << self
      alias_method :__srand, :srand

      def srand(*seed)
        before = __srand(*seed)
        @__seed_chosen = !seed.empty?
        before
      end

      # Without an argument, srand makes the new seed from the clock and the next
      # number of the generator, which has the one of the worker then.
      def __seed_worker(seed)
        return if @__seed_chosen

        __srand(seed)
        __srand
      end
    end
  end

  module Kernel
    def self.srand(*seed)
      ::Random.srand(*seed)
    end

    def srand(*seed)
      ::Random.srand(*seed)
    end
  end
end
