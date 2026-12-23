# mruby-json (vendored)

This directory is [mattn/mruby-json](https://github.com/mattn/mruby-json) at
commit `b9871a463a1c7b7c81a3100aa128a17539ad7e53`, with changes of this
repository: `git log -- mrbgems/mruby-json` shows them. It is vendored so that
the build does not fetch it from GitHub. The changes are in `src/mrb_json.c`
and `src/parson.c`, and `test/t/cases/json_documents.rb` of ngx_mruby tests
them.

`mrbgems/v2-build.rb` builds this directory in place of
`conf.gem github: 'mattn/mruby-json'` of `build_config.rb`. A fork of another
owner is built as the `build_config.rb` names it.

The `example/` directory, the configuration of Travis CI and the README of the
repository are left out. `src/parson.c` and `src/parson.h` are a fork of
[kgabis/parson](https://github.com/kgabis/parson) that mattn/mruby-json has in
its tree.

## License

The gem keeps the MIT license of mattn/mruby-json (see `mrbgem.rake`), and
parson its own MIT license (the text at the top of `src/parson.c` and
`src/parson.h`).
