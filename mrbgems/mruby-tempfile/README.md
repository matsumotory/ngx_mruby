# mruby-tempfile (vendored)

This directory is [iij/mruby-tempfile](https://github.com/iij/mruby-tempfile)
at commit `9b883438547020dae328e34c8a2fe736171cd0ab`, with changes of this
repository: `git log -- mrbgems/mruby-tempfile` shows them. It is vendored so
that the build does not fetch it from GitHub. `mrbgems/mruby-acme-client`
depends on it. The changes are in `mrblib/tempfile.rb`, and
`test/t/cases/openssl_classes.rb` of ngx_mruby tests them.

`mrbgems/v2-build.rb` builds this directory in place of the gem on GitHub. A
fork of another owner is built as the `build_config.rb` names it.

`run_test.rb`, the configuration of Travis CI and the README of the repository,
but for its license, are left out.

## License

Copyright (c) 2013 Internet Initiative Japan Inc.

Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the "Software"),
to deal in the Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
