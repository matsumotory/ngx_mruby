#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) whose variables get
# their values from the length of the client's body, in the server block, in a
# location and in a map, in front of an upstream that reports the header lines
# and the body of a request. It runs with CRuby, like the other helpers in this
# directory, for test/t/cases/subrequest_length_variables.rb.
#
# Usage: ruby test/t/cases/_subrequest_length_variables.rb [scripts | checks]
#
# With "scripts", the nginx has a configuration in which only Ruby code uses
# the length: no directive names a variable of it. With "checks", an access
# handler asks another location whether the request may go on, and that location
# answers with a variable.
#
# Ports: 18370 for nginx and 18371 for the upstream.
#
# /variables runs a subrequest for the location that the query names, and
# answers with the variables that its handler has before and after it. The
# other locations of the client go on to the upstream after the subrequest. The
# script prints one line "KEY=VALUE" for each request below, and the lines that
# private_nginx describes.

require_relative '_private_nginx'

# Answers one request on each connection with "LINES|BODY": the lines named
# Content-Length, Transfer-Encoding and X-NAME as they arrived, and the body
# that they announce, or what came of it within a second.
class ReportUpstream
  def initialize(port)
    @server = TCPServer.new('127.0.0.1', port)
    Thread.new { loop { Thread.new(@server.accept) { |sock| serve(sock) } } }
  end

  private

  def serve(sock)
    data = ''.b
    nil while !data.include?("\r\n\r\n") && fill(sock, data)
    head, body = data.split("\r\n\r\n", 2)
    body = body.to_s
    lines = head.to_s.split("\r\n").drop(1).select { |l| l =~ /\A(?:content-length|transfer-encoding|x-[a-z-]+):/i }
    length = lines.join("\n")[/^content-length:\s*(\d+)/i, 1].to_i
    nil while body.bytesize < length && fill(sock, body)
    answer = "#{lines.join(', ')}|#{body[0, length]}"
    sock.write("HTTP/1.1 200 OK\r\nContent-Length: #{answer.bytesize}\r\nX-User: alice\r\nConnection: close\r\n\r\n#{answer}")
  rescue Errno::ECONNRESET, Errno::EPIPE
    nil
  ensure
    sock.close
  end

  # nil at the end of the connection, or when nothing comes for a second
  def fill(sock, data)
    return nil unless IO.select([sock], nil, nil, 1)

    chunk = sock.readpartial(4096)
    data << chunk
  rescue EOFError
    nil
  end
end

BODY = "Content-Length: 5\r\n\r\nhello"
CHUNKED = "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"

REQUESTS = {
  # what the handler of the client's request has before and after
  'variables_body' => ['/variables?none', BODY],
  'variables_chunked' => ['/variables?none', CHUNKED],
  'variables_none' => ['/variables?none', nil],
  'variables_moved' => ['/variables?moved', BODY],
  'variables_mapped' => ['/variables?mapped_sub', BODY],
  'variables_map_handler' => ['/variables?uses_map_handler', BODY],
  # what the upstream of the client's request gets
  'proxied_server' => ['/proxied_server', BODY],
  'proxied_location' => ['/proxied_location', BODY],
  'proxied_location_server' => ['/proxied_location_server', BODY],
  'proxied_map' => ['/proxied_map', BODY],
  'proxied_handler' => ['/proxied_handler', BODY],
  # what the upstream of the subrequest gets
  'subrequest_server' => ['/answer?passes_server', BODY],
  'subrequest_location' => ['/answer?passes_location', BODY],
  'subrequest_map' => ['/answer?passes_map', BODY],
  'subrequest_map_chunked' => ['/answer?passes_map', CHUNKED],
  'subrequest_map_kept' => ['/answer?keeps_map', BODY],
  # what the client's request gets of the variables that the subrequest sets
  'gets_body' => ['/gets?sets', BODY],
  'gets_none' => ['/gets?sets', nil],
  'gets_upstream' => ['/gets?sets_after_upstream', BODY],
  'gets_directives' => ['/gets?uses_length_directive', BODY],
  'gets_handler' => ['/gets?uses_length_handler', BODY],
  'gets_map_handler' => ['/gets?uses_map_handler', BODY],
  'gets_after_handler' => ['/gets?set_after_handler', BODY],
  'gets_map_kept' => ['/gets?keeps_map', BODY],
  # the headers and the variables that the handler of the subrequest reads
  'reads_body' => ['/answer?reads', BODY],
  'reads_chunked' => ['/answer?reads', CHUNKED],
  'reads_none' => ['/answer?reads', nil],
  'reads_removed' => ['/answer?removes', BODY]
}.freeze

SCRIPT_REQUESTS = {
  'scripts_body' => ['/variables', BODY],
  'scripts_none' => ['/variables', nil]
}.freeze

# The location of each check, and the requests: without a body, with one, with
# an empty one, and in chunks. The client of a request with the good token is
# alice.
CHECKS = %w[clear clear_set mark user set_length service handler_length].freeze
CHECKED_BODIES = {
  'none' => nil,
  'body' => BODY,
  'empty' => "Content-Length: 0\r\n\r\n",
  'chunked' => CHUNKED,
  'long' => "Content-Length: 12\r\n\r\nhello, world"
}.freeze

DECLINED = 'Nginx.return Nginx::DECLINED'.freeze

def exchange(nginx, path, body)
  request = "#{body ? 'POST' : 'GET'} #{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n#{body || "\r\n"}"
  nginx.exchange(nginx.tcp(18370), request).split("\r\n\r\n", 2)[1].to_s
end

if ARGV[0] == 'scripts'
  private_nginx('subrequest_length_scripts', <<~CONF) do |nginx, result|
    http {
        access_log off;
        server {
            listen 127.0.0.1:18370;
            # nginx runs the handler again for the subrequest
            mruby_server_rewrite_handler_code '
              Nginx::Var.new.server_handler = Nginx::Request.new.headers_in["Content-Length"].to_s
              #{DECLINED}
            ';
            location = /declares {
                set $server_handler "";
            }
            location = /variables {
                set $by_set client;
                set $by_handler client;
                mruby_content_handler_code '
                  v = Nginx::Var.new
                  before = v.server_handler
                  Nginx::Async::HTTP.sub_request "/sets"
                  Nginx.rputs [before, v.server_handler, v.by_set, v.by_handler].inspect
                ';
            }
            location = /sets {
                set $by_set subrequest;
                mruby_content_handler_code '
                  Nginx::Var.new.by_handler = "subrequest"
                  Nginx.rputs "ok"
                ';
            }
        }
    }
  CONF
    SCRIPT_REQUESTS.each { |key, (path, body)| result[key] = exchange(nginx, path, body) }
  end
  exit
end

ReportUpstream.new(18371)

if ARGV[0] == 'checks'
  # what the access handler of the client's request does with the variable
  empty = 'Nginx.return(Nginx::Var.new.user.to_s.empty? ? 403 : Nginx::DECLINED)'
  denied = 'Nginx.return(Nginx::Var.new.denied == "1" ? 403 : Nginx::DECLINED)'
  private_nginx('subrequest_length_checks', <<~CONF) do |nginx, result|
    http {
        access_log off;
        # the server block has a limit of its own for the body
        server {
            listen 127.0.0.1:18370;
            proxy_http_version 1.1;
            proxy_set_header Connection close;
            if ($content_length ~ "^[0-9]{8,}$") {
                return 413;
            }
            # the check removes the name that the client gives
            location = /clear {
                set $user $http_x_user;
                mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check_clear"; #{empty}';
                proxy_set_header X-User $user;
                proxy_pass http://127.0.0.1:18371/;
            }
            location = /check_clear {
                mruby_content_handler_code '
                  good = Nginx::Request.new.headers_in["Authorization"] == "Bearer good"
                  Nginx::Var.new.user = good ? "alice" : ""
                  Nginx.rputs "checked"
                ';
            }
            location = /clear_set {
                set $user $http_x_user;
                mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check_clear_set"; #{empty}';
                proxy_set_header X-User $user;
                proxy_pass http://127.0.0.1:18371/;
            }
            location = /check_clear_set {
                set $user "";
                if ($http_authorization = "Bearer good") {
                    set $user alice;
                }
                return 200 checked;
            }
        }
        # only the location of the check uses the length
        server {
            listen 127.0.0.1:18370;
            server_name check;
            proxy_http_version 1.1;
            proxy_set_header Connection close;
            location = /mark {
                set $denied "";
                mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check_mark"; #{denied}';
                proxy_set_header X-User alice;
                proxy_pass http://127.0.0.1:18371/;
            }
            location = /check_mark {
                mruby_content_handler_code '
                  h = Nginx::Request.new.headers_in
                  if h["Content-Length"].to_i > 1000000 || h["Authorization"] != "Bearer good"
                    Nginx::Var.new.denied = "1"
                  end
                  Nginx.rputs "checked"
                ';
            }
            location = /user {
                set $user "";
                mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check_user"; #{empty}';
                proxy_set_header X-User $user;
                proxy_pass http://127.0.0.1:18371/;
            }
            location = /check_user {
                mruby_content_handler_code '
                  h = Nginx::Request.new.headers_in
                  if h["Content-Length"].to_i <= 1000000 && h["Authorization"] == "Bearer good"
                    Nginx::Var.new.user = "alice"
                  end
                  Nginx.rputs "checked"
                ';
            }
            location = /set_length {
                set $denied "";
                mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check_set_length"; #{denied}';
                proxy_set_header X-User alice;
                proxy_pass http://127.0.0.1:18371/;
            }
            location = /check_set_length {
                set $denied 1;
                if ($http_authorization = "Bearer good") {
                    set $denied "";
                }
                if ($content_length ~ "^[0-9]{2,}$") {
                    set $denied 1;
                }
                return 200 checked;
            }
            # another server answers the check, and a header filter takes the name
            location = /service {
                set $user $http_x_user;
                mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check_service"; #{empty}';
                proxy_set_header X-User $user;
                proxy_pass http://127.0.0.1:18371/;
            }
            location = /check_service {
                proxy_set_header Host service;
                proxy_set_header Connection close;
                proxy_set_header X-Length $content_length;
                proxy_pass http://127.0.0.1:18370/;
                mruby_output_header_filter_code '
                  v = Nginx::Var.new
                  v.user = v.upstream_http_x_service_user.to_s
                ';
            }
            # the check has a limit for the body
            location = /handler_length {
                set $denied "";
                mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check_handler_length"; #{denied}';
                proxy_set_header X-User alice;
                proxy_pass http://127.0.0.1:18371/;
            }
            location = /check_handler_length {
                mruby_content_handler_code '
                  h = Nginx::Request.new.headers_in
                  v = Nginx::Var.new
                  lengths = [h["Content-Length"], v.content_length, v.http_content_length].map { |l| l.to_i }
                  v.denied = "1" if lengths == [12, 12, 12] || h["Authorization"] != "Bearer good"
                  Nginx.rputs "checked"
                ';
            }
        }
        server {
            listen 127.0.0.1:18370;
            server_name service;
            set $service_user "";
            if ($http_authorization = "Bearer good") {
                set $service_user alice;
            }
            add_header X-Service-User $service_user;
            return 200 "length=[$http_x_length]";
        }
    }
  CONF
    CHECKS.each do |check|
      CHECKED_BODIES.each do |name, body|
        %w[good bad].each do |token|
          host = check.start_with?('clear') ? 'localhost' : 'check'
          head = "Host: #{host}\r\nConnection: close\r\nX-User: client\r\nAuthorization: Bearer #{token}\r\n"
          request = "#{body ? 'POST' : 'GET'} /#{check} HTTP/1.1\r\n#{head}#{body || "\r\n"}"
          head, answer = nginx.exchange(nginx.tcp(18370), request).split("\r\n\r\n", 2)
          status = head.to_s[/\AHTTP\S+ (\d+)/, 1]
          result["#{check}_#{name}_#{token}"] = status == '200' ? answer : status
        end
      end
    end
  end
  exit
end

private_nginx('subrequest_length_variables', <<~CONF) do |nginx, result|
  http {
      access_log off;
      map $http_content_length $mapped {
          "" none;
          default $http_content_length;
      }
      map $http_content_length $mapped_length {
          default $http_content_length;
      }
      map $mapped_length $mapped_again {
          default $mapped_length;
      }
      map $http_transfer_encoding $mapped_encoding {
          default $http_transfer_encoding;
      }
      map $http_content_length $mapped_word {
          default "$word-$http_content_length";
      }
      server {
          listen 127.0.0.1:18370;
          proxy_http_version 1.1;
          proxy_set_header Connection close;

          # nginx runs these again for a subrequest
          set $server_length $content_length;
          set $server_encoding $http_transfer_encoding;
          set $server_has_body no;
          if ($content_length) {
              set $server_has_body yes;
          }
          mruby_set_code $server_ruby 'Nginx::Request.new.headers_in["Content-Length"]';
          mruby_server_rewrite_handler_code '
            v = Nginx::Var.new
            v.server_handler = v.http_content_length.to_s
            #{DECLINED}
          ';

          location = /declares {
              set $server_handler "";
              set $by_set "";
              set $by_handler "";
          }

          location = /variables {
              mruby_content_handler_code '
                v = Nginx::Var.new
                read = lambda do
                  [v.server_length, v.server_encoding, v.server_has_body, v.server_ruby, v.server_handler]
                end
                before = read.call
                Nginx::Async::HTTP.sub_request "/" + v.args
                Nginx.rputs [before, read.call, v.mapped].inspect
              ';
          }
          location = /none {
              return 204;
          }
          location = /moved {
              error_page 404 /none;
              return 404;
          }

          location = /proxied_server {
              mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/none"; #{DECLINED}';
              proxy_set_header Content-Length $server_length;
              proxy_set_header X-Has-Body $server_has_body;
              proxy_pass http://127.0.0.1:18371/;
          }
          # the same directive in both locations, as an included file has it
          location = /proxied_location {
              set $location_length $content_length;
              mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/location_sub"; #{DECLINED}';
              proxy_set_header Content-Length $location_length;
              proxy_pass http://127.0.0.1:18371/;
          }
          location = /location_sub {
              set $location_length $content_length;
              return 204;
          }
          # the same set of a variable of the server block
          location = /proxied_location_server {
              set $location_length $server_length;
              mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/location_server_sub"; #{DECLINED}';
              proxy_set_header Content-Length $location_length;
              proxy_pass http://127.0.0.1:18371/;
          }
          location = /location_server_sub {
              set $location_length $server_length;
              return 204;
          }
          # the subrequest is the first that uses the map
          location = /proxied_map {
              mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/mapped_sub"; #{DECLINED}';
              proxy_set_header Content-Length $mapped;
              proxy_pass http://127.0.0.1:18371/;
          }
          location = /mapped_sub {
              proxy_set_header X-Mapped $mapped;
              proxy_pass http://127.0.0.1:18371/;
          }
          location = /proxied_handler {
              mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/none"; #{DECLINED}';
              proxy_set_header Content-Length $server_handler;
              proxy_set_header X-Ruby $server_ruby;
              proxy_pass http://127.0.0.1:18371/;
          }

          location = /answer {
              mruby_content_handler_code '
                Nginx::Var.new.mapped_length
                Nginx::Var.new.mapped_again
                Nginx::Var.new.mapped_encoding
                Nginx::Async::HTTP.sub_request "/" + Nginx::Var.new.args
                Nginx.rputs Nginx::Async::HTTP.last_response.body
              ';
          }
          location = /passes_server {
              proxy_set_header X-Length $server_length;
              proxy_set_header X-Has-Body $server_has_body;
              proxy_pass http://127.0.0.1:18371/;
          }
          location = /passes_location {
              set $location_length $http_content_length;
              proxy_set_header X-Length $location_length;
              proxy_set_header X-Now "[$content_length$http_content_length$http_transfer_encoding]";
              proxy_pass http://127.0.0.1:18371/;
          }
          # the server block, "set" and the client's request have used the map
          location = /passes_map {
              set $location_length $mapped;
              proxy_set_header Content-Length $mapped_again;
              proxy_set_header Transfer-Encoding $mapped_encoding;
              proxy_set_header X-Length $location_length;
              proxy_set_header X-Mapped $mapped;
              proxy_pass http://127.0.0.1:18371/;
          }
          # the map also uses a variable that changes between its uses
          location = /keeps_map {
              set $word one;
              set $by_set $mapped_word;
              set $word two;
              set $by_set "$by_set,$mapped_word";
              proxy_set_header X-Set $by_set;
              set $word three;
              proxy_set_header X-Mapped "$mapped_word,$mapped_word";
              proxy_pass http://127.0.0.1:18371/;
              mruby_output_header_filter_code '
                v = Nginx::Var.new
                v.word = "four"
                v.by_handler = v.mapped_word
              ';
          }
          location = /reads {
              mruby_content_handler_code '
                v = Nginx::Var.new
                h = Nginx::Request.new.headers_in
                Nginx.rputs [v.content_length, v.http_content_length, v.http_transfer_encoding, v.mapped,
                             h["Content-Length"], h["transfer-encoding"], h.all.keys].inspect
              ';
          }
          location = /removes {
              mruby_content_handler_code '
                v = Nginx::Var.new
                h = Nginx::Request.new.headers_in
                before = [v.content_length, v.http_content_length, h["Content-Length"], h.all.size]
                h.delete "Content-Length"
                h["X-Added"] = "1"
                Nginx.rputs [before, v.content_length, v.http_content_length, h["Content-Length"], h.all.keys].inspect
              ';
          }

          location = /gets {
              mruby_content_handler_code '
                v = Nginx::Var.new
                v.by_set = "client"
                v.by_handler = "client"
                Nginx::Async::HTTP.sub_request "/" + v.args
                Nginx.rputs [v.by_set, v.by_handler].inspect
              ';
          }
          location = /sets {
              set $by_set subrequest;
              mruby_content_handler_code '
                Nginx::Var.new.by_handler = "subrequest"
                Nginx.rputs "ok"
              ';
          }
          # the length is used after "set" has run, and not by the filter
          location = /sets_after_upstream {
              set $by_set subrequest;
              proxy_set_header Content-Length $content_length;
              proxy_pass http://127.0.0.1:18371/;
              mruby_output_header_filter_code 'Nginx::Var.new.by_handler = Nginx::Request.new.headers_out["X-User"]';
          }
          location = /uses_length_directive {
              if ($content_length) {
                  set $by_set body;
              }
              set $by_set "length $content_length";
              mruby_content_handler_code '
                Nginx::Var.new.by_handler = "subrequest"
                Nginx.rputs "ok"
              ';
          }
          location = /uses_length_handler {
              set $by_set subrequest;
              mruby_content_handler_code '
                v = Nginx::Var.new
                v.by_handler = "length " + Nginx::Request.new.headers_in["Content-Length"]
                Nginx.rputs "ok"
              ';
          }
          location = /uses_map_handler {
              set $by_set subrequest;
              mruby_content_handler_code '
                v = Nginx::Var.new
                v.by_handler = "mapped " + v.mapped
                Nginx.rputs "ok"
              ';
          }
          # the handler uses the length, and not the "set" that runs after it
          location = /set_after_handler {
              mruby_rewrite_handler_code '
                v = Nginx::Var.new
                v.by_handler = "length " + v.content_length
                #{DECLINED}
              ';
              set $by_set subrequest;
              return 204;
          }
      }
  }
CONF
  REQUESTS.each { |key, (path, body)| result[key] = exchange(nginx, path, body) }
end
