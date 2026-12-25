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

  class Stream
    class Async
      class << self
        # as Nginx::Async.sleep below
        def sleep(*args)
          __sleep(*args)
          begin
            Fiber.yield
          rescue Exception => e
            __wait_failed
            raise e
          end
        end
      end
    end
  end

  class Async
    class << self
      # Fiber.yield can raise after the timer or the subrequest has started,
      # for example in a block that a method written in C calls: the wait
      # did not begin, and __wait_failed tells nginx so before the exception
      # goes on.
      def sleep(*args)
        __sleep(*args)
        begin
          Fiber.yield
        rescue Exception => e
          __wait_failed
          raise e
        end
      end
    end

    class HTTP
      class << self
        def sub_request(location, query_param = nil)
          if query_param.is_a?(Hash)
            __sub_request(location, ::Nginx::Utils.encode_parameters(query_param))
          elsif query_param.is_a?(String)
            __sub_request(location, query_param)
          else
            __sub_request(location)
          end
          begin
            Fiber.yield
          rescue Exception => e
            ::Nginx::Async.__wait_failed
            raise e
          end
        end
      end

      class Response
        attr_reader :body, :headers, :status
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
