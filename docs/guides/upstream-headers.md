# Set the request headers that an upstream gets

This changes in v3.0.0, and you can try it in v3.0.0-alpha.5: a request
header that a script sets with `Nginx::Headers_in#[]=` is treated by nginx's proxy module as a header of
the client. On v2 it was not, and two things went wrong:

- A header that the location also set with `proxy_set_header` reached the
  upstream twice, once with the value of the script and once with that of
  `proxy_set_header`.
- A script that set `Host` sent a second `Host` line next to the one of the
  proxy module, and an nginx upstream answered 400.

On v3 the upstream gets one line of each header. A header that
`proxy_set_header`, or the proxy module itself (`Host`, `Connection` and
the others), sets has the value of the configuration; the other headers
that the script sets reach the upstream as the script sets them. To choose
such a header in Ruby, assign a variable and name it in `proxy_set_header`.

## The sample

The rewrite handler looks the API key up in a table of tenants, and answers
401 for a key that is not listed. It sets `X-Tenant`, which no
`proxy_set_header` of the location sets, and assigns the Host of the tenant
to `$backend_host`, which `proxy_set_header Host` names. It also sets
`X-Gateway`, which `proxy_set_header` sets as well, to show the change of
v3. The upstream answers with the three headers that it received; a `$http_`
variable joins the values of several lines of one name with commas.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/82-guide-upstream-headers.conf
script: test/html/guide_upstream_headers.rb
request: test/html/guide_upstream_headers.request
response: test/html/guide_upstream_headers.response
```

The client sent `X-Tenant: someone-else`; the script replaced it, and the
upstream received only the value of the script. The upstream received one
`X-Gateway` line, the one of `proxy_set_header`. On v2, it received the
line of the script as well, and the response would show two values. The
case also sends a key that is not listed and expects 401.

## What to keep in mind

- The upstream trusts `X-Tenant`, so take its value from a table of keys, as
  the sample does, not from the form of a key, such as its first letters,
  which any client can write.
- Change the request in the post_read, server rewrite, rewrite, access and
  content handlers and in `mruby_set`. Since v3.0.0, a change of the request
  in a log handler or an output filter, where it has no effect, raises a
  `RuntimeError` that names the method and the handler; v2 ignored it
  ([Where the methods work](../class_and_method/README.md#where-the-methods-work)).
- nginx uses a request header itself as the script left it, for example in
  `$http_user_agent`, `auth_basic` and `gzip`
  ([Changed request headers in nginx](../class_and_method/README.md#changed-request-headers-in-nginx)).
  What it decided when it received the request does not change, such as
  `$host` and the `server` block that it chose from `Host`. A value for
  `Content-Length` or `Transfer-Encoding` has no effect: nginx writes these
  two for the body that it sends.
- [Migrating from v2](../migration/README.md#scripts) lists the other
  changes that scripts see.
