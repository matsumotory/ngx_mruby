#!/usr/bin/env ruby
# Starts a second nginx with a generated configuration, observes it, and stops
# it. test/t/cases/directives.rb and test/t/cases/stream.rb run this file as
# a process of its own, which sends signals to that nginx and waits for it to
# end. The nginx that test.sh
# starts already has inline init hooks, and nginx rejects a second hook of the
# same kind in one context. The second nginx therefore shows what the
# first one cannot: the file versions of the init, init_worker and exit_worker
# hooks, and the order in which the hooks run. The mode stream_master runs a
# master process and a worker process, for stream cases that need the worker
# to shut down (worker_shutdown_timeout) or a worker process of its own.
# The mode http_filter has what the configuration of test.sh cannot have
# without changing every other case: an output filter in the http block, a
# content handler that only mruby_add_handler uses, and a log handler in one
# form only (test/t/cases/filter_inherit.rb). The mode http_sendfile has
# sendfile on and an error log of its own at the debug level (the log of the
# test nginx is shared with every other case), so that
# test/t/cases/filter_sendfile.rb can tell from the lines of its own requests
# whether nginx read a static file into memory and whether it sent the file
# with sendfile. The mode http_frozen_regexp runs a handler that freezes
# Regexp, after which no handler of the process can match again, and the mode
# http_removed_regexp one that removes the constants of that class
# (test/t/cases/match_state.rb). The configuration of the mode
# http_request_body refers to $request_body and $request_body_file, so nginx
# keeps the values of these variables in the request once something has read
# them. A reference counts for the whole http block, so in the nginx of test.sh
# it would change the other cases that read a request body
# (test/t/cases/request_body_variable.rb).
#
# The modes http_random and http_seeded_random run a master process and two
# workers, whose init_worker hooks of http and of stream log numbers of
# Kernel#rand (test/t/cases/random_workers.rb).
#
# Usage: ruby test/t/cases/_second_instance.rb http|http_random|http_seeded_random|http_filter|http_sendfile|http_frozen_regexp|http_removed_regexp|http_request_body|stream|stream_add_listener|stream_master
#
# NGINX_INSTALL_DIR names the nginx that test.sh installed. The second nginx
# runs in the foreground, uses the prefix
# NGINX_INSTALL_DIR/second_instance/MODE/ and listens on 127.0.0.1:18116 for
# the modes whose name starts with http, on 127.0.0.1:12357 for the modes
# stream and stream_add_listener, and on 127.0.0.1:12385 to 12388 for
# stream_master. It runs as a single process,
# except in stream_master, where it has a master process and one worker
# process. The hook files are the copies of test/html in
# NGINX_INSTALL_DIR/html. A dynamic module build loads the module with an
# absolute path.
#
# The script prints one "key=value" line for each observation:
#   reply   what the second nginx answered: the HTTP body for http, the bytes
#           of the stream session for stream
#   plain, script, log  http_filter only: the status line, the value of the
#           header X-Http-Filter and the body of GET /plain, of GET
#           /add_handler_cache.rb and of GET /log, joined with "|"
#   access_log  http_filter only: the lines of its access log, joined with "|"
#   header_only, with_body  http_sendfile only: the status line, the value of
#           the header X-Sendfile-Filter, the body without its last newline,
#           and how many of the lines that the request added to error.log
#           are lines "read: " of a file and lines "sendfile: @", joined
#           with "|"; GET of /header/filter_sendfile.txt and of
#           /body/filter_sendfile.txt
#   frozen, fresh, match  http_frozen_regexp only: the status line and the
#           body of GET /freeze, of GET /fresh and of GET /match, in that
#           order, joined with "|"
#   removed, string, fresh, match  http_removed_regexp only: the same of GET
#           /remove, of GET /string, of GET /fresh and of GET /match
#   set, rewrite, copy, file, sub_request, auth_request
#           http_request_body only: the status line and the body of a POST to
#           /set, to /rewrite of the server that reads the body too early, to
#           /copy, to /file, to /sub_request and to /auth_request, sent with
#           Content-Length in one write, with Content-Length and the body
#           after the headers, chunked, and over HTTP/2, in that order,
#           joined with "|"
#   copy_proxy, proxy, proxy_on, mirrored, rewrite_proxy, rewrite_redirect
#           http_request_body only: the same of /copy_proxy, of /proxy, of
#           /proxy_on, of /mirrored and of /rewrite_proxy and
#           /rewrite_redirect of the server that reads the body too early
#   seen    http_request_body only: what the log handlers of /copy_proxy and
#           /proxy and the header filter of /proxy read, as they wrote it to
#           error.log, joined with "|"
#   access_log  http_request_body: the lines of its access log, joined with "|"
#   http, stream  http_random and http_seeded_random only: the numbers that
#           the hooks of each worker logged, a worker after the other, joined
#           with "|"
#   trace   stream only: the trace that the session code wrote to error.log
#   add_listener  stream_add_listener only: what Nginx::Stream.add_listener
#           did when the session code called it, as the code wrote it to
#           error.log ("returned" or "CLASS: MESSAGE")
#   stdout  the lines that the hooks printed with p, joined with "|"
#   pp_unknown, pp_local, pp_none, pp_tcp4  stream_master only: the bytes of
#           a session on port 12385 (proxy_protocol) after the header
#           "PROXY UNKNOWN", after a version 2 LOCAL header and after a TCP4
#           header, and of a session on port 12386 (without proxy_protocol)
#   pp_values  stream_master only: what the code of those four sessions
#           logged for proxy_protocol_addr and proxy_protocol_ip, in that
#           order, joined with "|"
#   wait_pp, wait_plain  stream_master only: the bytes of the sessions on
#           port 12387 (proxy_protocol) and 12388 (without it) whose code
#           sleeps when nginx gets SIGQUIT
#   started stream_master only: how many times the code of those sessions
#           logged that it started
#   quit_seconds  stream_master only: the seconds from SIGQUIT until the
#           master process exited
#   worker_signals  stream_master only: how many times error.log says that a
#           worker process exited on a signal
#   exit    "exited N" or "ended by signal N" after SIGQUIT, or why the
#           process did not end
#   error   only when a step failed; the other keys may then be missing

require 'socket'
require 'fileutils'
require_relative '_dynamic_modules'

LIMIT = 30 # seconds for the start, for each exchange and for the stop
PORTS = { 'http' => 18116, 'http_random' => 18116, 'http_seeded_random' => 18116,
          'http_filter' => 18116, 'http_sendfile' => 18116,
          'http_frozen_regexp' => 18116, 'http_removed_regexp' => 18116, 'http_request_body' => 18116,
          'stream' => 12357, 'stream_add_listener' => 12357,
          'stream_master' => 12385 }.freeze

RANDOM_MODES = %w[http_random http_seeded_random].freeze
MASTER_MODES = ['stream_master', *RANDOM_MODES].freeze

HTTP_CONF = <<'CONF'
http {
    access_log off;

    mruby_init __HTML__/directives_init.rb;
    mruby_init_worker __HTML__/directives_init_worker.rb;
    mruby_exit_worker __HTML__/directives_exit_worker.rb;

    server {
        listen 127.0.0.1:__PORT__;

        # The hook files append to $init_order in the order they run.
        location /init_order {
            mruby_content_handler_code 'Nginx.rputs $init_order.join(",")';
        }
    }
}
CONF

# A header filter in the http block, which each location of the server runs
# (section 2.4 of docs/proposals/core-alpha1.md). /plain answers with
# nginx's return. A request for a .rb file runs it with mruby_add_handler,
# the only directive of the configuration that uses the content handler of
# the file form. /log has the only log handler, of the inline form; the
# access log writes the value that it assigns.
HTTP_FILTER_CONF = <<'CONF'
http {
    log_format filter_inherit '$request_uri $filter_inherit_log';
    access_log access.log filter_inherit;

    mruby_output_header_filter_code 'Nginx::Request.new.headers_out["X-Http-Filter"] = "ran"';

    server {
        listen 127.0.0.1:__PORT__;
        root __HTML__;
        set $filter_inherit_log "unset";

        location = /plain {
            return 200 "plain";
        }

        location ~ [.]rb$ {
            mruby_add_handler on;
        }

        location = /log {
            mruby_log_handler_code 'Nginx::Var.new.filter_inherit_log = "from-ruby"';
            return 200 "log";
        }
    }
}
CONF

# sendfile on, and a header filter in the server block, which each location
# inherits. /header/ serves a static file with that header filter alone;
# /body/ serves the same file with a body filter of its own as well. At the
# debug level, ngx_read_file (src/os/unix/ngx_files.c) writes a line
# "read: FD, ADDRESS, SIZE, OFFSET" when nginx's copy filter reads a part of
# the file into memory, which it does when a filter asks for the body in
# memory (r->filter_need_in_memory); with sendfile on, it still sends such a
# buffer with sendfile when no filter replaced it. nginx's sendfile chain
# writes a line "sendfile: @OFFSET ..." for each file buffer that it sends
# with sendfile(), on Linux (ngx_linux_sendfile_chain.c) and on macOS
# (ngx_darwin_sendfile_chain.c); the buffer that a body filter makes of its
# body gets none.
HTTP_SENDFILE_CONF = <<'CONF'
http {
    access_log off;
    sendfile on;

    server {
        listen 127.0.0.1:__PORT__;
        mruby_output_header_filter_code 'Nginx::Request.new.headers_out["X-Sendfile-Filter"] = "ran"';

        location /header/ {
            alias __HTML__/;
        }

        location /body/ {
            alias __HTML__/;
            mruby_output_body_filter_code 'f = Nginx::Filter.new; f.body = f.body.upcase';
        }
    }
}
CONF

# /freeze matches, freezes Regexp, waits, and prints its last match, so that
# the wait, the resume and the end of the run all come after the freeze.
# /fresh prints the last match without a match of its own. /match matches:
# mruby-onig-regexp raises, because it cannot store the last match.
HTTP_FROZEN_REGEXP_CONF = <<'CONF'
http {
    access_log off;

    server {
        listen 127.0.0.1:__PORT__;

        location = /freeze {
            mruby_content_handler_code '
                "id=frozen" =~ /id=(\w+)/
                Regexp.freeze
                Nginx::Async.sleep 1
                Nginx.rputs [$~[0], $1, Regexp.last_match[0]].inspect
            ';
        }

        location = /fresh {
            mruby_content_handler_code 'Nginx.rputs [$~, $1, Regexp.last_match].inspect';
        }

        location = /match {
            mruby_content_handler_code '
                begin
                  /id/.match("id")
                rescue => e
                  Nginx.rputs e.class.to_s
                end
            ';
        }
    }
}
CONF

# /remove matches, removes both constants of the class of regular expressions,
# runs the GC, waits, and prints its last match. No script can name the class
# after that. /string calls String#gsub, whose C function comes from
# mruby-onig-regexp, with a String as the pattern, and waits. /fresh prints
# the last match without a match of its own. /match cannot match any more.
HTTP_REMOVED_REGEXP_CONF = <<'CONF'
http {
    access_log off;

    server {
        listen 127.0.0.1:__PORT__;

        location = /remove {
            mruby_content_handler_code '
                "id=removed" =~ /id=(\w+)/
                [:Regexp, :OnigRegexp].each { |name| Object.__send__(:remove_const, name) }
                GC.start
                Nginx::Async.sleep 1
                Nginx.rputs [$~[0], $1].inspect
            ';
        }

        location = /string {
            mruby_content_handler_code '
                text = "a-b".gsub("-", "+")
                GC.start
                Nginx::Async.sleep 1
                Nginx.rputs text
            ';
        }

        location = /fresh {
            mruby_content_handler_code 'Nginx.rputs [$~, $1].inspect';
        }

        location = /match {
            mruby_content_handler_code '
                begin
                  "id" =~ /id/
                  Nginx.rputs "no exception"
                rescue NameError => e
                  Nginx.rputs e.class.to_s
                end
            ';
        }
    }
}
CONF

# Something reads $request_body before nginx has read the whole body: an
# mruby_set handler (/set), a server rewrite handler of a server that does not
# read the body (/rewrite), the set directive of nginx (/copy). Then handlers
# that wait for the body write what they read. In /file, nginx writes the body
# to a file, and the variable is $request_body_file. In /sub_request and
# in /auth_request, a subrequest, which has no body, reads the variable after
# nginx has read the body: one that the access handler waits for, and one of
# nginx's auth_request.
# In /copy_proxy, /proxy, /proxy_on, /mirrored and /rewrite_proxy, no handler
# waits for the body: proxy_pass or mirror of nginx reads it.
# In /rewrite_redirect, an access handler reads the variable, and
# Nginx.redirect leads to /rewrite.
HTTP_REQUEST_BODY_CONF = <<'CONF'
http {
    http2 on;
    log_format request_body '$uri [$request_body]';
    map $request_body_file $request_body_file_refers {
        default "";
    }
    access_log access.log request_body;

    server {
        listen 127.0.0.1:__PORT__;
        server_name localhost;
        set $access_body "";

        location = /set {
            mruby_enable_read_request_body on;
            mruby_set_code $seen 'Nginx::Request.new.body.inspect';
            mruby_access_handler_code 'Nginx::Var.new.access_body = Nginx::Request.new.body.inspect';
            mruby_content_handler_code '
                r = Nginx::Request.new
                Nginx.rputs [r.var.access_body, r.body.inspect, r.var.request_body.inspect, r.post_args.inspect].join(" ")
            ';
        }

        location = /copy {
            set $copy $request_body;
            mruby_enable_read_request_body on;
            mruby_access_handler_code 'Nginx::Var.new.access_body = Nginx::Request.new.body.inspect';
            mruby_content_handler_code 'Nginx.rputs [Nginx::Var.new.access_body, Nginx::Request.new.body.inspect].join(" ")';
        }

        location = /file {
            client_body_in_file_only clean;
            mruby_enable_read_request_body on;
            mruby_set_code $seen_file 'Nginx::Var.new.request_body_file.inspect';
            mruby_access_handler_code 'Nginx::Var.new.access_body = Nginx::Var.new.request_body_file.nil?.inspect';
            mruby_content_handler_code '
                v = Nginx::Var.new
                Nginx.rputs [v.access_body, v.request_body.inspect, v.request_body_file.to_s.include?("client_body_temp")].join(" ")
            ';
        }

        location = /sub_request {
            mruby_enable_read_request_body on;
            mruby_access_handler_code '
                Nginx::Async::HTTP.sub_request "/reads_request_body"
                sub = Nginx::Async::HTTP.last_response.body
                Nginx::Var.new.access_body = "#{sub} #{Nginx::Request.new.body.inspect}"
                Nginx.return Nginx::DECLINED
            ';
            mruby_content_handler_code 'Nginx.rputs [Nginx::Var.new.access_body, Nginx::Request.new.body.inspect].join(" ")';
        }

        location = /auth_request {
            mruby_enable_read_request_body on;
            mruby_rewrite_handler_code 'Nginx.return Nginx::DECLINED';
            auth_request /auth;
            mruby_content_handler_code 'Nginx.rputs Nginx::Request.new.body.inspect';
        }

        location = /auth {
            internal;
            set $auth_body "[$request_body]";
            return 204;
        }

        location = /reads_request_body {
            return 200 "[$request_body]";
        }

        location = /copy_proxy {
            access_log off;
            set $copy_proxy $request_body;
            mruby_log_handler_code 'Nginx.log Nginx::LOG_ERR, "seen in the log handler: #{Nginx::Request.new.body.inspect}"';
            proxy_pass http://127.0.0.1:__PORT__/upstream;
        }

        location = /proxy {
            mruby_set_code $seen_proxy '[Nginx::Request.new.body, Nginx::Var.new.request_body_file].inspect';
            mruby_output_header_filter_code 'Nginx.log Nginx::LOG_ERR, "seen in the filter: #{Nginx::Request.new.body.inspect}"';
            mruby_log_handler_code 'Nginx.log Nginx::LOG_ERR, "seen in the log handler: #{Nginx::Request.new.body.inspect}"';
            proxy_pass http://127.0.0.1:__PORT__/upstream;
        }

        location = /proxy_on {
            mruby_enable_read_request_body on;
            mruby_set_code $seen_proxy_on 'Nginx::Request.new.body.inspect';
            proxy_pass http://127.0.0.1:__PORT__/upstream;
        }

        location = /mirrored {
            mruby_set_code $seen_mirrored 'Nginx::Request.new.body.inspect';
            mirror /mirror;
            mruby_content_handler_code 'Nginx.rputs Nginx::Request.new.body.inspect';
        }

        location = /mirror {
            internal;
            return 204;
        }

        location = /upstream {
            access_log off;
            return 200 "answer of the upstream";
        }
    }

    server {
        listen 127.0.0.1:__PORT__;
        server_name rewrite.test;
        set $access_body "";
        mruby_server_rewrite_handler_code '
            r = Nginx::Request.new
            r.body if r.method == "POST"
            Nginx.return Nginx::DECLINED
        ';

        location = /rewrite {
            mruby_enable_read_request_body on;
            mruby_access_handler_code 'Nginx::Var.new.access_body = Nginx::Request.new.body.inspect';
            mruby_content_handler_code 'Nginx.rputs [Nginx::Var.new.access_body, Nginx::Request.new.body.inspect].join(" ")';
        }

        location = /rewrite_proxy {
            proxy_pass http://127.0.0.1:__PORT__/upstream;
        }

        # This one reads the variable, and the location of the redirect reads
        # the body.
        location = /rewrite_redirect {
            mruby_access_handler_code 'Nginx::Request.new.body; Nginx.redirect "/rewrite"';
        }
    }
}
CONF

# The numbers of Kernel#rand, Array#shuffle and #sample at the start of each
# worker, from the mrb_state of http and from that of stream. __SEED__ is the
# code of the init hooks, which run before nginx forks the workers.
RANDOM_CONF = <<'CONF'
http {
    access_log off;

    mruby_init_code 'rand; __SEED__';
    mruby_init_worker_code '
        numbers = Array.new(4) { rand(1_000_000_000) } + (1..9).to_a.shuffle + [(1..1000).to_a.sample]
        Nginx.errlogger Nginx::LOG_NOTICE, "http random: #{numbers.join(" ")};"
    ';

    server {
        listen 127.0.0.1:__PORT__;
    }
}

stream {
    mruby_stream_init_code 'rand; __SEED__';
    mruby_stream_init_worker_code '
        numbers = Array.new(4) { rand(1_000_000_000) } + (1..9).to_a.shuffle + [(1..1000).to_a.sample]
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "stream random: #{numbers.join(" ")};"
    ';
}
CONF

# The file version of each stream hook. A hook takes one of its two
# versions in a stream block: nginx refuses the second
# (test/t/cases/stream_duplicate_hooks.rb). The empty http block is there
# because the nginx built with this module does not start without one.
STREAM_CONF = <<'CONF'
http {
}

stream {
    mruby_stream_init __HTML__/stream_init.rb;

    mruby_stream_init_worker __HTML__/stream_init_worker.rb;

    mruby_stream_exit_worker __HTML__/stream_exit_worker.rb;

    server {
        listen 127.0.0.1:__PORT__;

        # This code runs while nginx reads the configuration, before every
        # init hook, and starts the trace that the hook files extend.
        mruby_stream_server_context_code 'Userdata.new.init_trace = "server_context_code"';

        mruby_stream_code 'Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "init trace=[#{Userdata.new.init_trace}]"';
        return "stream session ok";
    }
}
CONF

# Nginx::Stream.add_listener at run time. The server has no listen
# directive: its mruby_stream_server_context_code adds the listener while
# nginx reads the configuration, the use that the method is for. The session
# code then calls the method again and writes what happened to error.log.
# Running it in the second nginx keeps the nginx of test.sh and the later
# case files out of whatever the call does there.
STREAM_ADD_LISTENER_CONF = <<'CONF'
http {
}

stream {
    server {
        mruby_stream_server_context_code 'Nginx::Stream.add_listener({address: "127.0.0.1:__PORT__"})';

        mruby_stream_code '
            begin
              Nginx::Stream.add_listener({address: "127.0.0.1:__PORT__"})
              result = "returned"
            rescue => e
              result = "#{e.class}: #{e.message}"
            end
            Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "add_listener in a session: [#{result}]"
        ';
        return "stream session ok";
    }
}
CONF

# A master process and one worker, and worker_shutdown_timeout 1s.
# Ports 12385 (proxy_protocol) and 12386 (without it): the code reads
# proxy_protocol_addr and proxy_protocol_ip with the class and the instance
# methods and logs what they gave; the session goes on when the four agree.
# Ports 12387 (proxy_protocol) and 12388 (without it): the code logs a line
# and sleeps 10 seconds, much longer than the timeout. After SIGQUIT, the
# worker shuts down, and when the timeout expires nginx sets c->close on each
# session and calls its read handler: the session ends then, before the
# return directive runs, and the worker exits.
STREAM_MASTER_CONF = <<'CONF'
worker_shutdown_timeout 1s;

http {
}

stream {
    upstream stream_master_backend {
        server 127.0.0.1:12386;
    }

    server {
        listen 127.0.0.1:12385 proxy_protocol;
        listen 127.0.0.1:12386;
        mruby_stream_code '
            k = Nginx::Stream::Connection
            c = k.new "stream_master_backend"
            values = [k.proxy_protocol_addr, k.proxy_protocol_ip, c.proxy_protocol_addr, c.proxy_protocol_ip]
            Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "pp values: #{values.inspect}"
            k.stream_status = Nginx::Stream::ABORT unless values.uniq.size == 1
        ';
        return "pp $proxy_protocol_addr";
    }

    server {
        listen 127.0.0.1:12387 proxy_protocol;
        listen 127.0.0.1:12388;
        mruby_stream_code '
            Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "shutdown case: the code started on #{Nginx::Stream::Connection.local_port}"
            Nginx::Stream::Async.sleep 10000
            Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "shutdown case: the code resumed"
        ';
        return "slept";
    }
}
CONF

PP_V2_LOCAL = "\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00".b

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def configuration(mode, install, prefix)
  html = File.join(install, 'html')
  port = PORTS.fetch(mode).to_s
  body = { 'http' => HTTP_CONF, 'http_filter' => HTTP_FILTER_CONF, 'http_sendfile' => HTTP_SENDFILE_CONF,
           'http_frozen_regexp' => HTTP_FROZEN_REGEXP_CONF, 'http_removed_regexp' => HTTP_REMOVED_REGEXP_CONF,
           'http_request_body' => HTTP_REQUEST_BODY_CONF,
           'http_random' => RANDOM_CONF.gsub('__SEED__', ''),
           'http_seeded_random' => RANDOM_CONF.gsub('__SEED__', 'srand 42'),
           'stream' => STREAM_CONF, 'stream_master' => STREAM_MASTER_CONF }.fetch(mode, STREAM_ADD_LISTENER_CONF)
  [
    dynamic_module_lines(install),
    'daemon off;',
    MASTER_MODES.include?(mode) ? 'master_process on;' : 'master_process off;',
    "worker_processes #{RANDOM_MODES.include?(mode) ? 2 : 1};",
    "pid #{prefix}nginx.pid;",
    "error_log #{prefix}error.log #{mode == 'http_sendfile' ? 'debug' : 'notice'};",
    'events { worker_connections 64; }',
    body.gsub('__HTML__', html).gsub('__PORT__', port),
  ].join("\n")
end

def describe(status)
  status.signaled? ? "ended by signal #{status.termsig}" : "exited #{status.exitstatus}"
end

def port_open?(port)
  TCPSocket.new('127.0.0.1', port).close
  true
rescue Errno::ECONNREFUSED
  false
end

def read_until_close(sock)
  deadline = now + LIMIT
  data = ''.b
  loop do
    remaining = deadline - now
    raise "no close from nginx within #{LIMIT} seconds" if remaining <= 0
    next unless IO.select([sock], nil, nil, remaining)

    chunk = sock.read_nonblock(4096, exception: false)
    return data if chunk.nil?
    next if chunk == :wait_readable

    data << chunk
  end
end

def exchange(port, payload)
  Socket.tcp('127.0.0.1', port, connect_timeout: LIMIT) do |sock|
    sock.write(payload) unless payload.empty?
    read_until_close(sock)
  end
end

# Writes the parts, each 0.3 seconds after the one before.
def exchange_parts(port, parts)
  Socket.tcp('127.0.0.1', port, connect_timeout: LIMIT) do |sock|
    parts.each_with_index do |part, i|
      sleep 0.3 if i > 0
      sock.write(part)
    end
    read_until_close(sock)
  end
end

class SecondInstance
  attr_reader :result

  def initialize(mode)
    @mode = mode
    @port = PORTS.fetch(mode)
    @install = ENV.fetch('NGINX_INSTALL_DIR')
    @prefix = File.join(@install, 'second_instance', mode) + '/'
    @pid = nil
    @status = nil
    @result = {}
  end

  def run
    start
    observe
  rescue StandardError => e
    @result['error'] = e.message.gsub("\n", ' ')
  ensure
    @result['exit'] = stop if @pid
    collect
  end

  private

  def start
    raise "port #{@port} is already in use" if port_open?(@port)

    FileUtils.rm_rf(@prefix)
    FileUtils.mkdir_p(@prefix)
    conf = File.join(@prefix, 'nginx.conf')
    File.write(conf, configuration(@mode, @install, @prefix))
    @pid = Process.spawn(File.join(@install, 'sbin', 'nginx'),
                         '-p', @prefix, '-c', conf, '-e', File.join(@prefix, 'error.log'),
                         out: File.join(@prefix, 'stdout.log'),
                         err: File.join(@prefix, 'stderr.log'))
    wait_for_listen
  end

  def wait_for_listen
    deadline = now + LIMIT
    loop do
      if Process.waitpid(@pid, Process::WNOHANG)
        @status = $?
        raise "nginx ended during the start: #{describe(@status)}"
      end
      return if port_open?(@port)
      raise "nginx did not listen on #{@port} within #{LIMIT} seconds" if now > deadline

      sleep 0.1
    end
  end

  def observe
    return observe_master if @mode == 'stream_master'
    return observe_random if RANDOM_MODES.include?(@mode)
    return observe_filter if @mode == 'http_filter'
    return observe_sendfile if @mode == 'http_sendfile'
    return observe_request_body if @mode == 'http_request_body'
    return observe_paths('frozen' => '/freeze', 'fresh' => '/fresh', 'match' => '/match') if @mode == 'http_frozen_regexp'
    if @mode == 'http_removed_regexp'
      return observe_paths('removed' => '/remove', 'string' => '/string', 'fresh' => '/fresh', 'match' => '/match')
    end

    if @mode == 'http'
      raw = exchange(@port, "GET /init_order HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
      @result['reply'] = raw.split("\r\n\r\n", 2)[1].to_s
    else
      @result['reply'] = exchange(@port, '')
    end
  end

  # http_filter: three requests, then the access log, which nginx has written
  # when it closed each connection (access_log without a buffer).
  def observe_filter
    { 'plain' => '/plain', 'script' => '/add_handler_cache.rb', 'log' => '/log' }.each do |key, path|
      raw = exchange(@port, "GET #{path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
      head, body = raw.split("\r\n\r\n", 2)
      lines = head.to_s.split("\r\n")
      header = lines.drop(1).map { |l| l.split(':', 2) }.find { |name, _| name.downcase == 'x-http-filter' }
      @result[key] = [lines[0].to_s, header ? header[1].strip : '', body.to_s].join('|')
    end
    access = File.join(@prefix, 'access.log')
    @result['access_log'] = File.exist?(access) ? File.read(access).split("\n").join('|') : ''
  end

  # http_sendfile: one request at a time, each on a connection of its own
  # that nginx closes after the response (HTTP/1.0), so the lines that
  # error.log gained during the exchange are those of the request: nginx
  # writes them before it closes the connection.
  def observe_sendfile
    log = File.join(@prefix, 'error.log')
    { 'header_only' => '/header/filter_sendfile.txt', 'with_body' => '/body/filter_sendfile.txt' }.each do |key, path|
      from = File.size(log)
      raw = exchange(@port, "GET #{path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
      added = File.binread(log)[from..].to_s
      head, body = raw.split("\r\n\r\n", 2)
      lines = head.to_s.split("\r\n")
      header = lines.drop(1).map { |l| l.split(':', 2) }.find { |name, _| name.downcase == 'x-sendfile-filter' }
      reads = added.split("\n").count { |l| l =~ / read: \d+, \h+, \d+, \d+$/ }
      sent = added.split("\n").count { |l| l.include?(' sendfile: @') }
      @result[key] = [lines[0].to_s, header ? header[1].strip : '', body.to_s.chomp, reads.to_s, sent.to_s].join('|')
    end
  end

  # http_frozen_regexp and http_removed_regexp: one request for each path, in
  # this order
  def observe_paths(paths)
    paths.each do |key, path|
      head, body = exchange(@port, "GET #{path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").split("\r\n\r\n", 2)
      @result[key] = [head.to_s.split("\r\n")[0].to_s, body.to_s].join('|')
    end
  end

  # http_request_body: four requests for each path
  def observe_request_body
    paths = %w[set rewrite copy file sub_request auth_request copy_proxy proxy proxy_on mirrored rewrite_proxy rewrite_redirect]
    paths.each do |path|
      host = path.start_with?('rewrite') ? 'rewrite.test' : 'localhost'
      head = "POST /#{path} HTTP/1.1\r\nHost: #{host}\r\nConnection: close\r\n"
      length = "#{head}Content-Length: 7\r\n\r\n"
      @result[path] = [[length + 'a=1&b=2'], [length, 'a=1&b=2'],
                       [head + "Transfer-Encoding: chunked\r\n\r\n", "7\r\na=1&b=2\r\n", "0\r\n\r\n"]].map do |parts|
        answer(exchange_parts(@port, parts))
      end.push(http2_answer(host, path)).join('|')
    end
    # nginx writes the line of a request after it has sent the response, and
    # a single process ends at SIGQUIT without waiting for its requests
    log = File.join(@prefix, 'access.log')
    deadline = now + LIMIT
    sleep 0.05 until File.read(log).count("\n") >= 4 * (paths.size - 1) || now > deadline
  end

  # nginx reads every body of HTTP/2 after the handlers have started
  def http2_answer(host, path)
    `curl -s --http2-prior-knowledge --max-time #{LIMIT} -H 'Host: #{host}' -d 'a=1&b=2' -w ' HTTP/%{http_version} %{http_code}' http://127.0.0.1:#{@port}/#{path}`
  end

  def answer(raw)
    head, body = raw.split("\r\n\r\n", 2)
    status = head.to_s.split("\r\n")[0].to_s
    body = body.to_s
    # a chunked response of one chunk
    body = body.split("\r\n")[1].to_s if head.to_s =~ /^transfer-encoding: chunked/i
    "#{status} #{body.gsub("\n", ' ')}"
  end

  # http_random and http_seeded_random: what the hooks of both workers logged.
  # error.log also holds the source of the hooks, so the pattern accepts only
  # numbers.
  def observe_random
    log = File.join(@prefix, 'error.log')
    deadline = now + LIMIT
    %w[http stream].each do |module_name|
      lines = []
      until lines.size >= 2
        raise "the workers did not log their numbers within #{LIMIT} seconds" if now > deadline

        sleep 0.05
        lines = File.read(log).scan(/#{module_name} random: ([0-9 ]+);/).flatten
      end
      @result[module_name] = lines.join('|')
    end
  end

  # stream_master: the sessions without a PROXY source address, one after
  # the other, then the two sessions whose code sleeps; when the code of both
  # has logged that it started, SIGQUIT, and the time until the master
  # process exits.
  def observe_master
    @result['pp_unknown'] = session(12385, "PROXY UNKNOWN\r\n")
    @result['pp_local'] = session(12385, PP_V2_LOCAL)
    @result['pp_none'] = session(12386, '')
    @result['pp_tcp4'] = session(12385, "PROXY TCP4 192.0.2.10 127.0.0.1 40000 12385\r\n")
    # error.log also holds the source of the session code, so the pattern
    # accepts only what an inspect of the four values gives.
    log = File.join(@prefix, 'error.log')
    @result['pp_values'] = File.read(log).scan(/pp values: (\[[a-z0-9 ,."]*\])/).flatten.join('|')

    wait_pp = Thread.new { session(12387, "PROXY TCP4 192.0.2.10 127.0.0.1 40000 12387\r\n") }
    wait_plain = Thread.new { session(12388, '') }
    deadline = now + LIMIT
    until started_lines(log) >= 2
      raise "the code of the sessions did not start within #{LIMIT} seconds" if now > deadline

      sleep 0.05
    end
    quit_at = now
    @result['exit'] = stop
    @result['quit_seconds'] = format('%.2f', now - quit_at)
    @result['wait_pp'] = wait_pp.value
    @result['wait_plain'] = wait_plain.value
    @result['started'] = started_lines(log).to_s
    @result['worker_signals'] = File.read(log).scan(/worker process [0-9]+ exited on signal/).size.to_s
  end

  def session(port, payload)
    exchange(port, payload)
  rescue StandardError => e
    "<#{e.class}: #{e.message}>"
  end

  # error.log also holds the source of the session code, so the pattern
  # accepts only a port number after the text.
  def started_lines(log)
    return 0 unless File.exist?(log)

    File.read(log).scan(/shutdown case: the code started on [0-9]+/).size
  end

  # Sends SIGQUIT and waits for nginx to exit. A single nginx process runs the
  # exit_worker hooks and exits; a master process stops its worker and exits.
  # A single nginx process checks for the signal only after it has handled
  # its events, so a signal that arrives between that check and the next
  # wait for events stays unseen until the next event
  # (ngx_single_process_cycle). The signal is therefore sent again 1, 3, 7,
  # 15 seconds and so on after the first one, as test.sh does for the test
  # nginx ("Stopping nginx" in docs/test/README.md); a master process takes
  # the signal again without harm. A process that does not exit in time gets
  # SIGKILL, so no nginx stays behind.
  def stop
    return describe(@status) if @status

    Process.kill(:QUIT, @pid)
    start = now
    deadline = start + LIMIT
    step = 1
    resend = start + step
    loop do
      if Process.waitpid(@pid, Process::WNOHANG)
        @status = $?
        return describe(@status)
      end

      if now > deadline
        Process.kill(:KILL, @pid)
        Process.waitpid(@pid)
        return "killed after #{LIMIT} seconds"
      end
      if now > resend
        Process.kill(:QUIT, @pid)
        step *= 2
        resend += step
      end
      sleep 0.1
    end
  rescue Errno::ESRCH, Errno::ECHILD
    'gone before SIGQUIT'
  end

  # The hooks print with p, and nginx flushes stdout when it exits, so the
  # file is complete only after stop.
  def collect
    stdout = File.join(@prefix, 'stdout.log')
    if File.exist?(stdout)
      @result['stdout'] = File.read(stdout).split("\n").reject(&:empty?).join('|')
    end
    # A sanitizer build writes its reports to error.log (after nginx has
    # redirected stderr) or to stderr.log (before). Report the first one.
    %w[error.log stderr.log].each do |name|
      path = File.join(@prefix, name)
      next unless File.exist?(path)
      line = File.read(path).split("\n").find { |l| l =~ /runtime error:|AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer/ }
      if line && !@result.key?('sanitizer')
        @result['sanitizer'] = "#{name}: #{line.strip}"
      end
    end
    access_log = File.join(@prefix, 'access.log')
    if @mode == 'http_request_body' && File.exist?(access_log)
      @result['access_log'] = File.read(access_log).split("\n").join('|')
      # error.log also holds the code of the handlers, so the pattern accepts
      # only what an inspect of the body gives
      seen = File.read(File.join(@prefix, 'error.log')).scan(/seen in the (filter|log handler): (nil|"[a-z0-9=&]*")/)
      @result['seen'] = seen.map { |handler, body| "#{handler} #{body}" }.join('|')
    end
    log = File.join(@prefix, 'error.log')
    return unless !@mode.start_with?('http') && File.exist?(log)

    # error.log also holds the source of the session code, so the patterns
    # accept only the characters of a trace or of a result, not "#{".
    m = File.read(log).match(/init trace=\[([a-z_,]*)\]/)
    @result['trace'] = m[1] if m
    m = File.read(log).match(/add_listener in a session: \[([A-Za-z][^\]#]*)\]/)
    @result['add_listener'] = m[1] if m
  end
end

mode = ARGV[0]
unless PORTS.key?(mode)
  puts "error=unknown mode #{mode.inspect}"
  exit 1
end

instance = SecondInstance.new(mode)
instance.run
%w[error reply http stream plain script log access_log header_only with_body frozen removed string fresh match set rewrite copy file sub_request auth_request copy_proxy proxy proxy_on mirrored rewrite_proxy rewrite_redirect seen trace add_listener pp_unknown pp_local pp_none pp_tcp4 pp_values wait_pp wait_plain started quit_seconds worker_signals stdout exit sanitizer].each do |key|
  puts "#{key}=#{instance.result[key]}" if instance.result.key?(key)
end
