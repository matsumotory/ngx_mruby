# mruby-http (vendored)

This directory is [mattn/mruby-http](https://github.com/mattn/mruby-http) at
commit `003c2af0a059c50a3546001860108ff4bf3a2cac`, vendored so that the build
does not fetch it from GitHub and so that its http_parser carries the fix for
[CVE-2020-8287](https://nvd.nist.gov/vuln/detail/CVE-2020-8287).

On `next`, the `test` build of `build_config.rb` names this directory
(`conf.gem './mrbgems/mruby-http'`); the default build does not take
mruby-http. On the v2 line, `mrbgems/v2-build.rb` builds this directory in
place of `conf.gem github: 'mattn/mruby-http'` of `build_config.rb`.

`include/mrb_http.h`, `include/http_parser.h` and `mrbgem.rake` are mattn's
files, unchanged, and `src/mrb_http.c` is mattn's file with changes of this
repository: `git log -- mrbgems/mruby-http` shows them. `src/http_parser.c` is
`http_parser.c` from node v10.23.1's `deps/http_parser`. It is the same file
as mattn's with one addition: when a second `Transfer-Encoding` header field
is read, the parser clears its chunked flag, so a request with two
`Transfer-Encoding` fields (the second a token other than `chunked`) is no
longer parsed as chunked ("http: unset `F_CHUNKED` on new `Transfer-Encoding`",
nodejs/http-parser#530, commit `b89c40dee981`). `include/http_parser.h` is
byte-for-byte the same in both, so it is mattn's file unchanged.

The gem keeps the MIT license of mattn/mruby-http (see `mrbgem.rake`).
