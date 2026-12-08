# Write what Ruby decided into the access log

New in v3.0.0; you can try it in v3.0.0-alpha.5. A handler often decides something about a request that the
access log should show: the tenant of an API key, its plan, or the model
that the request was routed to. On v2, nginx ran the mruby log handlers
after `access_log` had written its line, so a variable that a log handler
assigned never reached the line. A value from an earlier handler had to be
turned into a String and assigned to a variable that a `set` of the
`server` or the `location` declared.

On v3, three parts work together:

- [`Nginx::Request#store`](../class_and_method/README.md#nginxrequeststore---hash)
  is a Hash that every handler and filter of the same request reads, so an
  access handler can leave a Ruby value there for the log handler.
- The log handlers run before `access_log`, which writes the variables that
  they assign
  ([the release notes](../releases/v3.0.0.md#access_log-writes-the-variables-that-mruby-log-handlers-set-and-the-status-that-was-sent-770)).
- [`mruby_variable`](../directives/README.md#mruby_variable) declares the
  variables of the log line in the `http` block, with a default, without a
  `set` in the `server` or the `location`.

## The sample

The access handler looks the API key up in a table of accounts. It leaves
the account, a Hash, in the store, or answers 401 for an unknown key. The
log handler writes the tenant and the plan of the account into the
variables of the `log_format`; a refused request keeps their default `-`.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/80-guide-access-log.conf
script: test/html/guide_access_log_auth.rb
script: test/html/guide_access_log.rb
compared: test/html/guide_access_log.expected
```

The case sends two requests, one with the key `demo-key` and one with an
unknown key, and compares the two lines that nginx appended to the access
log with the lines above.

## What to keep in mind

- The store belongs to the request: it stays after an internal redirect
  (`error_page`, `try_files`, a named location), and a subrequest has a
  store of its own. Do not keep the store in a global variable, or the next
  request of the worker sees it.
- A log handler runs after the response has been sent. It may assign
  variables, but changing the request or the response there raises a
  `RuntimeError`
  ([Where the methods work](../class_and_method/README.md#where-the-methods-work)).
- `mruby_variable` refuses a name that nginx or another module defines,
  such as `$uri` or a `$http_` variable, and is allowed only in the `http`
  block. Its default may contain variables, which nginx computes at the
  first read in the request.
