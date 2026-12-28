# mruby-stringio (vendored)

This directory is [ksss/mruby-stringio](https://github.com/ksss/mruby-stringio)
at commit `ce75107c48f43d6b23d28935e6ec77fdeed47afe`, with changes of this
repository: `git log -- mrbgems/mruby-stringio` shows them. It is vendored so
that a version of ngx_mruby builds the same gem whenever it is built.
`mrbgems/rack-based-api` depends on it, for the `rack.input` of a handler. The
changes are in `src/stringio.c` and `mrblib/stringio.rb`, and
`test/stringio.rb` and `test/t/cases/stringio_arguments.rb` of ngx_mruby test
them. The e-mail address of the author in `mrbgem.rake` is left out.

On the v2 line, `mrbgems/v2-build.rb` builds this directory in place of the gem
on GitHub. A fork of another owner, and a version that `checksum_hash:` or
`branch:` names, are built as the `build_config.rb` names them. On the v3 line,
`mrbgems/rack-based-api` names this directory, so a `build_config.rb` needs no
line for it, and one with a line for a mruby-stringio of another place builds
that one.

`Rakefile`, the configuration of the CI and the README of the repository are
left out.

## License

The gem keeps the MIT license of ksss/mruby-stringio (`LICENCE.txt`).
