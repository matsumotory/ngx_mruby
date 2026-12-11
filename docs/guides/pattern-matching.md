# Match a request with Ruby patterns

New in v3.0.0; you can try it in v3.0.0-alpha.5. ngx_mruby v3.0.0 bundles
mruby 4.1.1, where v2 bundles mruby 3.3.0. Scripts can use the syntax that
mruby added after 3.3.0, among them pattern
matching (`case` with `in`) and `it` for the parameter of a block, and the
methods that mruby 3.4 to 4.1 added. On v2, a script that dispatches on the
method and the parts of a path compares them one by one with `if` and
indexes.

## The sample

The content handler of `/v1/` matches the method and the parts of the path
with array patterns, and binds the id of an order to a variable in the
pattern. It reads the query with a block that uses `it`. A request that no
pattern matches gets 404.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/83-guide-pattern-matching.conf
script: test/html/guide_pattern_matching.rb
request: test/html/guide_pattern_matching.request
response: test/html/guide_pattern_matching.response
```

The case also sends `POST /v1/orders/42`, which no pattern matches, and
gets 404.

## What to keep in mind

- A Hash pattern (`in {model: String}`) matches Symbol keys. `JSON.parse`
  returns String keys, so match its result with array patterns or read the
  keys first.
- A script that runs on v2 as well cannot use this syntax: mruby 3.3.0
  stops at it when nginx reads the configuration or the script.
- mruby 4.1 changes more than the syntax; [the release notes of
  v3.0.0](../releases/v3.0.0.md#the-bundled-mruby-is-411-instead-of-330-561-678-917-988)
  and [Migrating from v2](../migration/README.md#scripts) list what
  scripts see.
- The pre-releases up to v3.0.0-alpha.5 bundle mruby 4.1.0-rc2, which has
  the same syntax.
