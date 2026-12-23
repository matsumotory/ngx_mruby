# mruby-digest (vendored)

This directory is [iij/mruby-digest](https://github.com/iij/mruby-digest) at
commit `2bd4627d3430921a4290f7622b3e891979d5cee0`, with changes of this
repository: `git log -- mrbgems/mruby-digest` shows them. It is vendored so
that the build does not fetch it from GitHub. The changes are in
`src/digest.c`, and `test/t/cases/digest_values.rb` of ngx_mruby tests them.

`mrbgems/v2-build.rb` builds this directory in place of
`conf.gem github: 'iij/mruby-digest'` of `build_config.rb`. A fork of another
owner is built as the `build_config.rb` names it.

`Makefile`, `run_test.rb`, the configuration of Travis CI and the README of the
repository, but for its license, are left out.

## License

Copyright (c) 2012 Internet Initiative Japan Inc.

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
