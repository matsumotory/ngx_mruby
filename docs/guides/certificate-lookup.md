# Choose the certificate by server name

An HTTPS server that answers for several names has to send each client
the certificate of the name that the client sends in the TLS handshake
(Server Name Indication, SNI). ngx_mruby runs a Ruby handshake handler
([`mruby_ssl_handshake_handler`](../directives/README.md#mruby_ssl_handshake_handler-and-mruby_ssl_handshake_handler_code))
while OpenSSL chooses the certificate of a connection, and
[`Nginx::SSL`](../class_and_method/README.md#nginxssl-class) there reads
the server name and sets the certificate. v2 has the same handler and
the same methods. This guide shows the form that reads no file during the
handshake.

## When nginx alone is enough

nginx chooses the certificate by SNI without ngx_mruby in two ways:

- A `server` block for each name, with its own `server_name`,
  `ssl_certificate` and `ssl_certificate_key`. nginx loads these files
  once, when it reads the configuration.
- Since nginx 1.15.9, `ssl_certificate` and `ssl_certificate_key` accept
  variables, for example a `map` from `$ssl_server_name` to a file, and
  since 1.15.10 the value `data:$variable` takes the PEM from a variable
  ([the reference of `ssl_certificate`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_certificate)).
  nginx then loads the certificate for each handshake;
  since 1.27.4, `ssl_certificate_cache` keeps the loaded certificates.

Use one of these when a list of names in the configuration covers your
names: they need no code. A handshake handler is for the case where the
choice is code: a rule over the name instead of a list, a table that the
Ruby code of the server builds and shares with its other handlers, or a
choice that is logged with `Nginx::SSL.log`.

## How to write it

Read the certificate and the key of each name once, while nginx reads
the configuration, into a table:
[`mruby_init_code`](../directives/README.md#mruby_init-and-mruby_init_code)
in the `http` block, or
[`mruby_server_context_handler_code`](../directives/README.md#mruby_server_context_handler_code)
in the `server` block, which the sample uses. Both run in the master
process with the privileges that nginx was started with, so they can read
key files that only root reads, as nginx does for `ssl_certificate_key`
([Trust boundary](../security/trust-boundary.md#the-trusted-side-the-configuration-and-the-code-it-loads)).
Each worker gets a copy of the table when it starts. When the code raises,
for example because a file is missing, nginx refuses the configuration:
it does not start, and a reload keeps the previous configuration. A
certificate that changes on disk reaches the handshake after
`nginx -s reload`, which reads the configuration again.

The handshake handler looks the server name up in that table and gives
the certificate and the key with
[`certificate_data=`](../class_and_method/README.md#nginxsslcertificate_datastring)
and
[`certificate_key_data=`](../class_and_method/README.md#nginxsslcertificate_key_datastring).
The client chooses the name: look it up, and never build a file path
from it ([Trust boundary](../security/trust-boundary.md#what-the-operators-code-is-responsible-for)).
A handshake whose handler sets no certificate gets the one of
`ssl_certificate`, when `ssl_certificate` names files and not variables
(the item before the last of "What to keep in mind"). Give `mruby_ssl_handshake_handler` the argument
`cache`, or write the code with `mruby_ssl_handshake_handler_code`, so
that the worker does not read the script from disk on each handshake.

## The sample

The server reads the certificates of `a.example.test` and
`b.example.test` into the table `GUIDE_CERTIFICATES` while nginx reads the
configuration. Its default certificate, the one of `ssl_certificate`, has
the name `default.example.test`. `__NGXDOCROOT__` is the directory into
which `test.sh` writes the three certificates; write the directory of your
certificates there.

```sample
case: test/t/cases/guides.rb
conf: test/conf/conf.d/86-guide-certificate.conf
script: test/html/guide_certificate.rb
compared: test/html/guide_certificate.expected
```

The case connects with `openssl s_client` four times: with each name of
the table, with `c.example.test`, which the table does not have, and
without a server name. Each line above is the name that the client sent
and the name in the certificate that nginx sent back.

## What to keep in mind

- The handler runs inside OpenSSL's certificate callback, and the worker
  waits for it. `Nginx::Async` raises a `RuntimeError` there, because no
  request exists yet. Do not ask a network service or read a file in the
  handler: [`certificate=`](../class_and_method/README.md#nginxsslcertificatestring)
  and `certificate_key=` take paths, and the worker reads those files
  during the handshake.
- `certificate_data=` and `certificate_key_data=` hand the PEM text to
  OpenSSL, which parses it in each handshake where the handler sets it.
  `ssl_certificate_cache` does not apply to it. The cost per handshake has
  not been measured.
- The handler of the sample looks the name up as the client sent it, so
  the case of the letters matters.
  A client that sends no server name gets an empty string from
  `servername`, and the default certificate.
- When the handler raises, the handshake fails, and the client gets no
  certificate.
- The constants that the code of any server defines are in the one
  `mrb_state` of the `http` block, which all servers share: give the
  table a name that no other script uses.
- Do not combine the handler with variables in `ssl_certificate` or
  `ssl_certificate_key` in the same `server` block. The source shows why:
  when a server has a handshake handler, ngx_mruby calls
  `SSL_CTX_set_cert_cb` on the SSL context of the server while it merges
  the configuration, and a context has one certificate callback, so this
  replaces the callback that nginx registers to load a certificate given
  by variables. nginx then does not load the certificate of the variables,
  and a handshake whose handler sets nothing does not get it. No test
  covers this combination.
- No test covers a resumed TLS 1.3 session.
