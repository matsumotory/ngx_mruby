# mruby-forwardable (vendored)

This directory is
[takahashim/mruby-forwardable](https://github.com/takahashim/mruby-forwardable)
at commit `de5082ec98ade1833c87c3ee17913c640cba4037`, without changes of the
code: only the e-mail address in the comment at the top of
`mrblib/forwardable.rb` is left out. It is vendored so that a version of
ngx_mruby builds the same gem whenever it is built. `mrbgems/mruby-acme-client`
depends on it.

`mrbgems/v2-build.rb` builds this directory in place of the gem on GitHub. A
fork of another owner, and a version that `checksum_hash:` or `branch:` names,
are built as the `build_config.rb` names them.

`Rakefile`, `build_config_sample.rb`, the configuration of Travis CI and the
README of the repository, but for its license and authors, are left out.

## License

BSDL from CRuby's (`BSDL`).

The original library in CRuby is written by Keiju ISHITSUKA. The mruby version
is ported by Masayoshi Takahashi.
