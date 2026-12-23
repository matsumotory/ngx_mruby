#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) for the listening
# sockets that the nginx of test.sh cannot have, and prints what it observed.
# It runs with CRuby, like the other helpers in this directory.
#
# Usage: ruby test/t/cases/_listen.rb MODE
#
#   unix_ports   listen on UNIX-domain sockets, stream and ssl
#                (test/t/cases/listen_unix_ports.rb):
#     stream     "remote_port,local_port" that Nginx::Stream::Connection
#                gave in each of three sessions, joined with "|"
#     reply      what the client of the last session got
#     ssl        local_port that Nginx::SSL gave in a handshake
#   add_listener  addresses that Nginx::Server#add_listener adds
#                (test/t/cases/add_listener_addresses.rb): the body of a
#                request through each of them
#     ipv4       127.0.0.1:18370
#     ipv6       [::1]:18370, or "no address ::1" on a system without it
#     unix       unix:add_listener_http.sock
#   stream_names what nginx -t prints for two servers of a stream block with
#                the same server_name and the same address, both given by
#                Nginx::Stream.add_listener
#                (test/t/cases/stream_add_listener_names.rb): not in
#                "key=value" lines
#   stream_server_name  which code runs on a listen that two servers of a
#                stream block share and that chooses among them by the name
#                in the TLS handshake (test/t/cases/stream_server_name.rb):
#                what the client got, and the servers whose code ran, joined
#                with "|"
#     default_reply, default_ran  for the name of the default server
#     other_reply, other_ran      for the name of the other server
#     pass_reply, pass_ran        for the name of the other server, on a
#                listen that passes each name to a listen of its own
#
# The modes that start nginx also print the lines that private_nginx
# describes.

require_relative '_private_nginx'

# The first record of a TLS 1.2 handshake for a server name: enough for nginx
# to choose the server and to call the certificate callback.
def client_hello(name)
  extension = ->(type, data) { [type, data.bytesize].pack('nn') + data }
  extensions = extension.call(0, [name.bytesize + 3, 0, name.bytesize].pack('nCn') + name) +
               extension.call(10, [4, 0x001d, 0x0017].pack('n*')) +
               extension.call(11, [1, 0].pack('CC')) +
               extension.call(13, [10, 0x0401, 0x0403, 0x0804, 0x0501, 0x0601].pack('n*'))
  ciphers = [0xc02f, 0xc02b, 0xc030, 0xc02c].pack('n*')
  hello = [0x0303].pack('n') + "\x01".b * 32 + "\x00".b + [ciphers.bytesize].pack('n') + ciphers + "\x01\x00".b +
          [extensions.bytesize].pack('n') + extensions
  handshake = "\x01".b + [hello.bytesize].pack('N')[1, 3] + hello
  [22, 0x0301, handshake.bytesize].pack('Cnn') + handshake
end

def unix_ports
  html = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'html')
  private_nginx('unix_ports', <<~CONF) do |nginx, result|
    http {
        server {
            listen unix:ssl.sock ssl;
            ssl_certificate #{html}/localhost.crt;
            ssl_certificate_key #{html}/localhost.key;
            mruby_ssl_handshake_handler_code '
                Nginx::SSL.log Nginx::LOG_NOTICE, "ssl local_port=[\#{Nginx::SSL.new.local_port}]"
            ';
        }
    }

    stream {
        server {
            listen unix:stream.sock;
            mruby_stream_code '
                c = Nginx::Stream::Connection
                Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "stream ports=[\#{c.remote_port},\#{c.local_port}]"
            ';
            return "unix session";
        }
    }
  CONF
    3.times { result['reply'] = nginx.exchange(nginx.unix('stream.sock')) }
    result['stream'] = nginx.logged(/stream ports=\[([0-9,]+)\]/).join('|')

    # The client closes after its first record; the callback has run by the
    # time that nginx has answered it.
    sock = nginx.unix('ssl.sock')
    sock.write(client_hello('localhost'))
    IO.select([sock], nil, nil, PrivateNginx::LIMIT)
    sock.close
    result['ssl'] = nginx.logged(/ssl local_port=\[([0-9]+)\]/).join('|')
  end
end

def ipv6_loopback?
  TCPServer.new('::1', 0).close
  true
rescue SystemCallError
  false
end

def add_listener
  ipv6 = ipv6_loopback?
  private_nginx('add_listener', <<~CONF) do |nginx, result|
    http {
        server {
            mruby_server_context_handler_code '
                s = Nginx::Server.new
                s.add_listener({address: "127.0.0.1:18370"})
                #{'s.add_listener({address: "[::1]:18370"})' if ipv6}
                s.add_listener({address: "unix:add_listener_http.sock"})
            ';
            location / {
                return 200 "$server_addr $server_port";
            }
        }
    }
  CONF
    body = lambda do |sock|
      nginx.exchange(sock, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n").split("\r\n\r\n", 2)[1]
    end
    result['ipv4'] = body.call(nginx.tcp(18370))
    result['ipv6'] = ipv6 ? body.call(nginx.tcp(18370, '::1')) : 'no address ::1'
    result['unix'] = body.call(nginx.unix('add_listener_http.sock'))
  end
end

# The code of each server drops the address that it made and runs the GC, so
# that nothing of the String is left when nginx names the address.
def stream_names
  server = <<~CONF
    server {
        server_name names.example.test;
        mruby_stream_server_context_code '
            Nginx::Stream.add_listener({address: "unix:" + "a_socket_of_two_servers" + ".sock"})
            200.times { |i| "a String that takes the place of another one \#{i}" }
            GC.start
        ';
        return "a server";
    }
  CONF
  puts PrivateNginx.new('stream_names', "http {\n}\n\nstream {\n#{server * 2}}").check
end

def stream_server_name
  code = ->(name) { %(mruby_stream_code 'Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "code of [#{name}]"';) }
  private_nginx('stream_server_name', <<~CONF) do |nginx, result|
    http {
    }

    stream {
        # One listen for two names. The block with default_server is the
        # server of the session until nginx has read the name.
        server {
            listen 127.0.0.1:18376 default_server;
            server_name a.example.test;
            ssl_preread on;
            #{code.call('a')}
            return "server a";
        }

        server {
            listen 127.0.0.1:18376;
            server_name b.example.test;
            ssl_preread on;
            #{code.call('b')}
            return "server b";
        }

        # A listen that passes the connection on by the name, and a listen
        # for each name.
        map $ssl_preread_server_name $listen_of_name {
            a.example.test 127.0.0.1:18378;
            b.example.test 127.0.0.1:18379;
        }

        server {
            listen 127.0.0.1:18377;
            ssl_preread on;
            pass $listen_of_name;
        }

        server {
            listen 127.0.0.1:18378;
            #{code.call('own listen of a')}
            return "own listen of a";
        }

        server {
            listen 127.0.0.1:18379;
            #{code.call('own listen of b')}
            return "own listen of b";
        }
    }
  CONF
    ran = 0
    { 'default' => [18376, 'a.example.test'], 'other' => [18376, 'b.example.test'],
      'pass' => [18377, 'b.example.test'] }.each do |key, (port, name)|
      result["#{key}_reply"] = nginx.exchange(nginx.tcp(port), client_hello(name))
      codes = nginx.logged(/: \*\d+ code of \[([a-z ]+)\]/)
      result["#{key}_ran"] = codes.drop(ran).join('|')
      ran = codes.size
    end
  end
end

MODES = %w[unix_ports add_listener stream_names stream_server_name].freeze

unless MODES.include?(ARGV[0])
  puts "error=unknown mode #{ARGV[0].inspect}"
  exit 1
end

send(ARGV[0])
