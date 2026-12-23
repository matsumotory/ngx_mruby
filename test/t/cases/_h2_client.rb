# encoding: ascii-8bit
# An HTTP/2 client that cancels its requests, for
# test/t/cases/signature_remote_keys.rb. curl, the HTTP/2 client of
# HttpVersions (test/t/client.rb), ends a request only with its connection and
# not at a point that the case chooses.
#
# It speaks HTTP/2 over TCP without TLS and without an upgrade (RFC 9113,
# section 3.3), which nginx accepts with "http2 on" on a port without ssl, and
# reads no response.
require 'socket'

class H2Client
  HEADERS = 1
  RST_STREAM = 3
  SETTINGS = 4
  PING = 6
  ACK = 1
  END_STREAM = 1
  END_HEADERS = 4
  CANCEL = 8

  # Longer than any wait of the case, for a machine under load.
  LIMIT = 60

  def initialize(port)
    @socket = Socket.tcp('127.0.0.1', port, connect_timeout: LIMIT)
    # Each frame is sent at once, and does not wait for an answer to the one before.
    @socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
    @stream = -1
    # The preface with empty SETTINGS, and the acknowledgment of those of nginx.
    @socket.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", frame(SETTINGS, 0, 0), frame(SETTINGS, ACK, 0))
  end

  # Sends a GET request without a body, and returns the number of its stream.
  def get(path, headers = {})
    @socket.write(request(path, headers))
    @stream
  end

  # Cancels the requests of the streams, and returns when nginx has read that.
  def cancel(*streams)
    @socket.write(streams.map { |stream| frame(RST_STREAM, 0, stream, [CANCEL].pack('N')) }.join)
    ping
  end

  # A request and its cancel in one write, so that nginx reads both at once.
  def get_and_cancel(path, headers = {})
    @socket.write(request(path, headers), frame(RST_STREAM, 0, @stream, [CANCEL].pack('N')))
    ping
  end

  def close
    @socket.close
  end

  private

  def request(path, headers)
    @stream += 2
    fields = { ':method' => 'GET', ':scheme' => 'http', ':authority' => '127.0.0.1', ':path' => path }
    # Each field as a literal without indexing and without Huffman coding (RFC
    # 7541, section 6.2.2).
    block = fields.merge(headers).map { |name, value| "\x00#{string(name.downcase)}#{string(value)}" }.join
    frame(HEADERS, END_STREAM | END_HEADERS, @stream, block)
  end

  # nginx answers a PING after the frames before it.
  def ping
    @socket.write(frame(PING, 0, 0, 'ngxmruby'))
    loop do
      high, low, type, flags = read(9).unpack('CnCC')
      read(high << 16 | low)
      return if type == PING && flags & ACK != 0
    end
  end

  def read(length)
    bytes = ''.b
    while bytes.bytesize < length
      raise 'nginx does not answer the HTTP/2 client' unless IO.select([@socket], nil, nil, LIMIT)

      bytes << @socket.readpartial(length - bytes.bytesize)
    end
    bytes
  end

  def frame(type, flags, stream, payload = '')
    [payload.bytesize >> 16, payload.bytesize & 0xffff, type, flags, stream].pack('CnCCN') + payload
  end

  # The length, an integer with a prefix of 7 bits (RFC 7541, section 5.1), and
  # the bytes.
  def string(value)
    length = value.bytesize
    return [length].pack('C') + value if length < 127

    prefix = [127]
    length -= 127
    while length >= 128
      prefix << (length % 128 | 128)
      length /= 128
    end
    (prefix << length).pack('C*') + value
  end
end
