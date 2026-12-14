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

    def args_to_hash(args)
      Hash[*args.split('&').map { |arg| arg.split('=', 2) }.flatten]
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

      def escape(str)
        reserved_str = [
          'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'n', 'm', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
          'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
          '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
          '-', '.', '_', '~'
        ]
        tmp = ''
        str = str.to_s
        # Percent-encoding works on bytes. String#size and String#[] count
        # characters instead when mruby is built with MRB_UTF8_STRING (the
        # mruby-encoding gem of mruby 4.x), so walk the bytes explicitly.
        str.bytesize.times do |idx|
          chr = str.byteslice(idx, 1)
          tmp += if reserved_str.include?(chr)
                   chr
                 else
                   '%' + chr.unpack1('H*').upcase
                 end
        end
        tmp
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
          rescue FiberError => e
            ::Nginx::Async.__abandon_wait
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
