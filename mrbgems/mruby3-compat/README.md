# mruby3-compat

ngx_mruby 2.x bundled mruby 3.3.0 up to v2.7.22 and bundles mruby 4.1.1 now.
This gem gives scripts, and the gems that a build adds, the behavior that they
had with mruby 3.3.0. The default build has it.

## In a build_config.rb of your own

Name it in each `MRuby::Build` whose scripts were written for mruby 3.3, after
the gemboxes:

```ruby
MRuby::Build.new('host') do |conf|
  toolchain :gcc
  conf.gembox '../../mrbgems/ngx-mruby-core'
  conf.gem './mrbgems/mruby3-compat'
  # ...
  conf.gem './mrbgems/ngx_mruby_mrblib'
end
```

A `build_config.rb` that was written for v2.7.22 or earlier needs no change:
[v2-build.rb](../v2-build.rb), which the Makefile loads, adds this gem to a
build that takes one of mruby's own gemboxes (such as `full-core`) or that
names `ngx_mruby_mrblib` without `ngx-mruby-core.gembox`, and prints a line
that says so. A build that takes `ngx-mruby-core.gembox` and does not name this
gem gets the behavior of mruby 4.1.1 with the fixes that "Do not" in `AGENTS.md`
lists.

Remove `mruby/build` after you add or remove this gem: it changes how the whole
of mruby is compiled.

## What it restores

The methods are defined once, when the mrb_state is opened, so a script that
defines one of them again replaces it as before. The methods that are new in
mruby 4.1 are there as well.

Strings of `inspect` and `to_s`:

| | With this gem (mruby 3.3) | mruby 4.1.1 |
|---|---|---|
| `Exception#inspect`, also in the lines of `error.log` and of `nginx -t` | `boom (RuntimeError)` | `#<RuntimeError: boom>` |
| `Hash#inspect`, `#to_s` | `{:a=>1, "b"=>2}` | `{a: 1, "b" => 2}` |
| `Set#inspect`, `#to_s` | `#<Set: {1, 2}>` | `Set[1, 2]` |
| `String#inspect`, `#dump`, `Symbol#inspect` | `"\xe3"` | `"\xE3"` |
| `Float#to_s`, `#inspect`, and JSON | `0.3` for `0.1 + 0.2` (15 digits) | `0.30000000000000004` |
| `NoMethodError#message` | `undefined method 'x'` | `undefined method 'x' for NilClass` |
| `Complex(1, 2)` | `(1.0+2.0i)` | `(1+2i)` |

Methods:

- `Exception#message` calls `to_s`, which a class can define.
- The blocks of `Array.new(n)`, `Array#index` and `Array#delete` are called from
  Ruby code, so that they can wait in `Nginx::Async.sleep` and
  `Nginx::Async::HTTP.sub_request`. `Array.new(-1)` raises `ArgumentError`.
- `find` and `sort_by` of a subclass of Array go through the `each` that it
  defines.
- No method of Array, Hash and String calls the `[]` that a script defines for
  the object or for an argument, so that such a `[]` can use them: in mruby 4.1
  itself, `each`, `fetch`, `dig`, `transform_values`, `merge` with a block and
  others do ("How it works" below). It can be defined in a subclass, in
  Array, Hash or String, in a module that they include, or for one object. The
  `method_added` and `singleton_method_added` that a script defines for all
  classes or objects are called for these classes and objects as well. The
  exceptions: a module that defines its `[]` after a class has included it; an
  object that gets a `[]` when its class defines a `singleton_method_added`
  that does not call `super`; and a class that removes `[]` with
  `undef_method`, whose `map`, `each` and other methods raise `NoMethodError`.
- `private` and `protected` change nothing, and every method can be called with
  a receiver: `obj.sprintf(...)`, `Object.remove_const(:X)`, `obj.initialize`.
- `include`, `prepend` and `extend` call the `append_features`,
  `prepend_features` and `extend_object` that a module defines.
- `Kernel.puts` and the like call the method that a script defines in `Kernel`
  or `Object`. `FileTest` is a class.
- `&`, `|`, `^`, `~`, `<<`, `>>`, `allbits?`, `anybits?` and `nobits?` work with
  a Float; `1.step(3.0)` counts in Float; `(1.0..2.5).size` is 2.
- `Random` and `srand` give the numbers of mruby 3.3 for a seed, and
  `shuffle` and `sample` the same order and elements.
- `sort` and `sort!` with a block keep the order of the elements that the block
  calls equal.
- `sprintf("%d%", 50)` is `50%`; `String#chars` splits at the characters of
  UTF-8; `strip` and `lstrip` keep a NUL byte at the beginning;
  `String#valid_encoding?` exists; `Hash#merge`, `Hash#update`, `Array#concat`
  and `String#concat` take any number of arguments, also none;
  `Hash#default_proc=` takes any object with a method `call`, and
  `Hash#default_proc` then returns a Proc that calls it.
- In a build with `MRB_UTF8_STRING`, which mruby-encoding defines as well and
  the default build does not, `String#strip` and `#rstrip` remove all the white
  space at the end of a String with multibyte characters, `String#insert` takes
  the index of a character, and `String#gsub` and `#sub` with a String as the
  pattern replace characters as a whole, as in Ruby.
- `Set` is the class of mruby 3.3: `to_a`, `each`, `first`, `join`, `inspect`
  and the others give the elements in the order in which they were added, where
  mruby 4.1 gives them in the order of its table. A subclass can have instance
  variables and an `add` of its own, a String in a Set is a frozen copy,
  `flatten` takes more than 16 Sets in each other, and `flatten_merge` exists.
- `Array#fill(obj, start)`, and `Array#fill(obj, start, length)` with a negative
  length, change nothing when `start` is behind the end, and `uniq` with a
  block gives an Array for a subclass as well. A Range that reaches past the
  end grows the Array, with the fix of mruby that "Do not" in `AGENTS.md`
  lists.
- `nil` can stand for an argument that is left out in `flatten(nil)`,
  `flatten!(nil)` and `File.expand_path(path, nil)`, and `Array#last(nil)` is
  `[]`. `Complex#fdiv(0)` has infinite parts.
- `Proc#parameters` and `Method#parameters` name the keywords right.

Syntax (the parser of mruby 4.1 is Prism):

- A constant can be assigned in a method (`def m; LIMIT = 1; end`).
- `#@ivar`, `#@@cvar` and `#$gvar` in a string, a symbol or a regular expression
  are text: `"Ticket #@id"`, `/^#$/`.
- `break`, `next`, `redo` and `retry` outside of a loop and `return` in the body
  of a class are no syntax errors. `next` in `begin ... rescue ... end` outside
  of a loop ends the method or the code of the handler.
- `begin ... else ... end` without `rescue` runs the statements of `else` after
  those of the body, and has their value.
- `return` and `break` in a branch of an expression whose value is used, such as
  `x = if a then return 1 else return 2 end`.
- `/(?<name>...)/ =~ string` makes no local variable `name`, and `it` is the name
  of a method.
- `ensure` without statements changes nothing: the value or the exception of the
  body stays (since v2.8.3 also without this gem).
- A range and a regular expression in a condition are true (`if 1..3`).
- A regular expression that the engine refuses raises `RegexpError` when it
  runs, and not a syntax error.
- The comment `# shareable_constant_value:` has no effect.
- A heredoc can hold more than 65535 bytes, as with mruby 3.3. A string in
  quotes cannot, also as with mruby 3.3.
- A script that is not UTF-8 is read byte by byte, with any magic comment.

Gems written in C that are not part of mruby:

- A function that is declared with another number of arguments than it reads can
  be called as before.
- An object that wraps C data can have a class without
  `MRB_SET_INSTANCE_TT(klass, MRB_TT_DATA)`.
- `MRB_FROZEN_P`, `MRB_SET_FROZEN_FLAG` and `MRB_UNSET_FROZEN_FLAG` exist.

## What differs from mruby 3.3 although this gem is built

Syntax. nginx reports these when it reads the configuration (`nginx -t`, start
and reload), except for code that a script passes to `eval`:

| Code | mruby 4.1.1 | What to write |
|---|---|---|
| `yield` outside of a method in code that never runs, such as `(yield 1) if false` | `Invalid yield` | remove it |
| `else` without `rescue` in the body of a method, a class, a module, a lambda or a block with `do` | `unexpected 'else'` | remove the `else` |
| `_1 = 5`, `def m(_1)` | `_1 is reserved for numbered parameters` | another name |
| `"\u12"` (fewer than four digits), `/\MA/` | `invalid Unicode escape sequence`, `Invalid escape character syntax` | `"\u0012"` |
| `defined?` without an operand | `expected an expression after` | remove it |
| `foo(1;)`, `[1;]` | `unexpected ';'` | remove the `;` |
| `obj[1, b: 2] = 3`, `obj[1, &blk] = 3` | `unexpected keyword arg given in index assignment` | `obj[1, { b: 2 }] = 3` |
| `foo "a" { }` | `unexpected '{' after a method call without parenthesis` | `foo("a") { }` |
| from 52 blocks in each other on, from 51 when the innermost block has a statement (mruby 3.3: 64); from 85 levels of `if` or of `unless` with `else` on (127), and of `a ? b : c ? ...`, of `x = y = ...` or of calls with parentheses on (253); an `if` in a block counts for both, so that 32 such pairs fail (43) | `nesting too deep` | fewer levels |

The text of every other syntax error is different as well. The file in it is
the same, and so is the line, except for code that is not closed: a missing
`end` is reported at the last line and at the line of the `def`, `if` or `do`
(mruby 3.3: the line after the last one), a String without its closing quote at
the last line, and a heredoc without its end at the line where it begins.

When the script runs:

- `next` in `begin ... rescue ... end` in a `while` or `until` loop goes on with
  the next round, where it ended the method.
- `return` in a block of handler code ends the code, where it raised
  `LocalJumpError`.
- Calculations with Float use all 53 bits, where mruby 3.3 dropped two, and give
  the results of Ruby. Comparisons and roundings change with them:

  | Code | mruby 3.3 | now, and Ruby |
  |---|---|---|
  | `1.1 + 2.2 == 3.3` | `true` | `false` |
  | `2.675.round(2)`, `1.15.round(1)` | `2.67`, `1.1` | `2.68`, `1.2` |
  | `(0.29 * 100).to_i`, `(0.3 / 0.1).to_i` | `29`, `3` | `28`, `2` |
  | `(1.1 * 100).ceil`, `(1.1 * 100).floor` | `110`, `109` | `111`, `110` |

  Calculate amounts and limits with Integers, compare with a tolerance, and round
  before `to_i`. The last of the 15 printed digits can be another one as well.
- Other results that were wrong in mruby 3.3 are right: comparisons with
  `Float::NAN`, bit operations with integers above 64 bits, `-7.divmod(1.5)`,
  `15.round(-1)`, `1e100.to_s`, `Array#flatten(-1)`, `"1.9".succ` (`"2.0"`, and
  not `"1.10"`), `{ |a, | }` with an Array (its first element), `begin ... end
  until true` (runs once), `break` of a `while` loop in `begin ... ensure` (the
  statements of `ensure` ran twice), `x&.n += 1` for `nil`, `module_function`
  without arguments, `to_a`, `entries` and `union` of a subclass of Array
  and `except` of one of Hash (an Array and a Hash), and `Array#fill` with a
  Range that begins before the Array (`RangeError`, where it filled from the
  beginning) or of no element behind the end (`[1].fill(0, 3, 0)` grows the
  Array to 3 elements), with a start before the Array (`[1, 2].fill(0, -5, 2)`
  fills from the beginning, where it raised `IndexError`, and so does
  `[1, 2].fill(-5, 2) { 0 }`, where it returned the Array unchanged), and of a
  frozen Array that fills no element (`FrozenError`, where it returned the
  Array), `Set#hash` (the order of the elements changed it), `==` of a
  subclass of Set with a Set, `Set#reset` (it returned the Hash inside of the
  Set), and `Set#flatten!` of a frozen Set with a Set in it (it changed the
  Set).
- In the block of `String#gsub`, `#gsub!` and `#scan`, `$1`, `$&` and the like
  are those of the current match, where they kept the values of the first one,
  and they follow an assignment to `$~`
  ([onig-regexp-compat](../onig-regexp-compat/mrblib/onig_regexp.rb)).
- `obj[key]` in a script calls the `[]` that a script defines in Hash, Array,
  String or a subclass. `include?`, `min`, `max` and `count` of an Array do not
  go through an `each` that a subclass defines.
- `sprintf("%.1f", 4.25)` is `4.2`: a tie is rounded to the even digit, as in C
  and Ruby. mruby 3.3 gave `4.3`, and for other ties the lower digit.
- `Array#rindex` with an argument and a block uses the block, where it used the
  argument. `String#partition` and `#rpartition` give a separator of a subclass
  of String as a String.
- The order of `instance_variables`, of the instance variables in
  `Object#inspect`, and of `methods` and `constants`.
- In a build with `MRB_UTF8_STRING`, String has the results of Ruby where
  mruby 3.3 had others:

  | Code | mruby 3.3 | now, and Ruby |
  |---|---|---|
  | `"é".upcase`, and `downcase`, `capitalize`, `swapcase` and `casecmp?` with letters that are not ASCII | `"é"` | `"É"` |
  | the same methods for a String with bytes that are not UTF-8, such as `"\xffabc".upcase` | `"\xffABC"` | `ArgumentError` |
  | `"aあ".succ`, `"aあ".next` | `"bあ"` | `"aぃ"` |
  | `"x\xe3\x81".size`: each byte of a character that is not whole is one element, also for `[]` and `each_char` | `2` | `3` |
  | `"あい".byteindex("い", 1)`, and `byterindex`, with a position inside of a character | `3` | `IndexError` |
  | `"aあbいa".gsub(/[ab]/, {"a" => "X", "b" => "Y"})`, and `sub`, with a regular expression and a Hash | `"XあXい"` | `"XあYいX"` |
  | `"\xed\xa0\x80".valid_encoding?` (a surrogate), and the same for a character above U+10FFFF or with more bytes than it needs | `true` | `false` |
- `hash` of a String, a number, an Array and the like is another number, so
  `key.hash % n` picks another one of n servers. mruby can change it again. A
  number that stays the same in every version comes from a digest:
  `Digest::MD5.hexdigest(key)[0, 8].hex % n`.
- More calls with arguments of a wrong type or number raise, or raise another
  class of exception, such as an accessor of `attr_reader` with an argument
  (`ArgumentError`), `[1, nil].max` (`ArgumentError`) and `"a".center(nil)`
  (`TypeError`). `Hash#rehash` raises `FrozenError` for a frozen Hash.
- `Method#arity` and `Proc#arity` of a function written in C are its number of
  arguments, where they were -1, and `parameters` has them.
- A state holds at most 65536 symbols that are not part of mruby itself
  (`MRB_SYMBOL_MAX`, which `v2-build.rb` sets). mruby frees the ones that
  nothing refers to when the limit is reached, and raises `RuntimeError`
  (`symbol table overflow`) when all of them are in use. mruby 3.3 had no limit.
- `MRUBY_VERSION` and the like, and the version in the line `mechanism enabled`
  of the log.

Not restored for safety: `yield` outside of a method stays a syntax error (the
table above), because code that the parser let pass would take the block from a
register that can hold any local variable.

C extensions that use `mrb_open_allocf()`, `mrb_default_allocf()`, the functions
`mrb_pool_*`, the macros `RSTR_SET_*_FLAG` or the AST of the old parser need a
change; see `doc/mruby3.4.md`, `doc/mruby4.0.md` and `NEWS.md` of mruby.

## How it works

- `src/` and `mrblib/` hold the methods.
- `mruby-set/set.rb` is the Set of mruby 3.3. `mrbgem.rake` compiles it into
  mruby-set in place of the Ruby code of mruby 4.1, so a gem that uses Set gets
  it wherever `build_config.rb` names the gem.
- `headers/` stands in front of the headers of mruby and Prism in the include
  path of the build (`mrbgem.rake`): `mruby/proc.h` and `mruby/class.h` make
  every method public where mruby gives it its visibility, `prism.h` wraps
  `pm_parse()` and changes the tree that it returns, and `mruby.h` and
  `mruby/data.h` are for the gems that are not mruby's own. The files include
  the originals with `#include_next`, which GCC and Clang have.
- `src/aref.c` keeps the `[]` of a script away from the methods of mruby. Many of
  them are Ruby code, which the VM of mruby 4.1 runs with the `[]` of the object
  for every `self[key]` and `other[key]`. When a class, a module or an object
  gets a `[]`, a C function takes its place. It gives the element to `obj[key]`
  in Ruby code that is compiled into the build, and runs the method of the
  script for every other caller, which costs such a call about 240 instructions
  more on arm64. Objects without such a `[]` do not reach it. The class
  methods `method_added` and `singleton_method_added` of Array, Hash and
  String, and their method `singleton_method_added`, find out when such a `[]`
  is defined, and then call the method of the same name that follows them in
  the ancestors, as `super` does, also when a script calls them by an alias.
- `headers/prism.h` cuts a string of a heredoc of more than 65535 bytes into
  parts that the code joins when it runs: the code generator of mruby 4.1
  holds the length of a string literal in 16 bits.

The changes of the directory `mruby/` itself are those that "Do not" in
`AGENTS.md` lists. The tests are in
`test/t/cases/mruby3_compat.rb`, which also calls every public method of Array,
Hash and String for a subclass with a `[]`
(`test/t/cases/_mruby3_compat_aref.rb`), with a C extension in
`test/mrbgems/mruby3-compat-ext`.
