# The handler of /aref (test/conf/conf.d/105-core-ext.conf): the methods of
# Array, Hash and String read the elements of an object whose class defines []
# without calling it (mrbgems/core-ext/src/aref.c). It calls every public
# method of the three classes, and of Enumerable and Comparable, for two
# subclasses: one without a method of its own, and one whose [] raises. The
# results, what the blocks get, and the object after the call have to be the
# same for both, as they are with CRuby 3.4.
#
# The response has a line for each method that differs, for which there are no
# arguments below, or that raises with all of them, and then the number of
# methods. A method that a new mruby adds needs its arguments here.

# test.sh builds mruby with MRB_GC_STRESS, a full GC at every allocation, with
# which this takes half a minute.
GC.disable
class ArefCalled < StandardError
end

class ArefList < Array
end

class ArefListRaising < Array
  def [](*args)
    raise ArefCalled
  end
end

class ArefTable < Hash
end

class ArefTableRaising < Hash
  def [](*args)
    raise ArefCalled
  end
end

class ArefText < String
end

class ArefTextRaising < String
  def [](*args)
    raise ArefCalled
  end
end

# The classes to make receivers and arguments of
class ArefKit
  def initialize(list, table, text)
    @list = list
    @table = table
    @text = text
  end

  def a(*elements)
    @list.new(elements)
  end

  def h(hash)
    @table.new.replace(hash)
  end

  def s(string)
    @text.new(string)
  end

  # The value as text, without the names of the classes, and without a method
  # that a subclass could answer in another way
  def show(value, depth = 0)
    return '...' if depth > 6

    case value
    when nil, true, false, Integer, Symbol then value.inspect
    when Float then "f#{(value * 1000).round}"
    when String then "#{value.class == @text ? 's' : ''}'#{String.new(value).tr("\n", '/')}'"
    when Array then "#{value.class == @list ? 'a' : ''}[#{Array.new(value).map { |e| show(e, depth + 1) }.join(', ')}]"
    when Hash
      pairs = {}.replace(value).to_a.map { |pair| "#{show(pair.first, depth + 1)}=>#{show(pair.last, depth + 1)}" }
      "#{value.class == @table ? 'h' : ''}{#{pairs.join(', ')}}"
    when Proc then 'proc'
    when Enumerator::Lazy, Enumerator then "each:#{show(value.first(6), depth + 1)}"
    else value.class.to_s
    end
  end

  def call(receiver, name, args)
    log = []
    args = args.dup
    block = args.pop if Proc === args.last
    wrapped = block && proc do |*values|
      log << show(values)
      raise StopIteration if log.size > 40

      block.call(*values)
    end
    result = begin
      show(receiver.__send__(name, *args, &wrapped))
    rescue StandardError, SystemStackError => e
      "raise #{e.class}"
    end
    "#{result} #{log.join} #{show(receiver)}"
  end
end

# Regular expressions, when there is a Regexp
AREF_RE = proc { |*sources| Object.const_defined?(:Regexp) ? sources.map { |source| Regexp.new(source) } : [] }

# Blocks
AREF_SELF = proc { |x| x }
AREF_LAST = proc { |*x| x.last }
AREF_ODD = proc { |x, y| x == 1 || x == 'b' || x == 'l' || y == 2 }
AREF_YES = proc { true }
AREF_NO = proc { false }
AREF_PAIR = proc { |x, y| [x, y] }
AREF_CMP = proc { |x, y| x.to_s <=> y.to_s }
AREF_SUM = proc { |x, y| "#{x}#{y}" }
AREF_TWO = proc { |x| x.to_s <=> '2' }

# The calls without arguments, with and without a block
AREF_PLAIN = proc { [[], [AREF_SELF]] }
AREF_ENUM = proc { [[], [AREF_SELF], [AREF_YES], [AREF_NO], [AREF_LAST]] }
AREF_CHARS = proc { |k| [[], ['l'], [k.s('l')], ['lo', 'x'], ['l', AREF_SELF]] }

# name => the lists of arguments to call it with; a Proc at the end is the block
AREF_ENUM_CALLS = {
  # no arguments
  'to_a entries sort lazy uniq each_with_index reverse_each tally each_entry' => AREF_PLAIN,
  'all? any? none? one? count filter filter_map find_all select map collect collect_concat flat_map partition reject ' \
  'find detect find_index group_by max_by min_by minmax_by sort_by take_while drop_while chunk sum cycle' => AREF_ENUM,
  'to_h' => proc { [[], [AREF_PAIR]] },
  'max min' => proc { [[], [2], [AREF_CMP], [2, AREF_CMP]] },
  'minmax' => proc { [[], [AREF_CMP]] },
  'chunk_while' => proc { [[AREF_YES], [AREF_NO]] },
  'each_cons each_slice' => proc { [[2], [2, AREF_SELF]] },
  'each_with_object' => proc { [[[]], [[], proc { |x, memo| memo << x }]] },
  'drop take first' => proc { [[2], [0]] },
  'include? member?' => proc { |k| [[1], ['b'], [:b], [k.a(1, 2)]] },
  'grep grep_v' => proc { [[Integer], [Array, AREF_SELF]] },
  'inject reduce' => proc { [[AREF_SUM], ['', AREF_SUM], [:+], [0, :+]] },
  'zip' => proc { |k| [[[1, 2]], [k.a(3, 4), k.a(5)], [k.h(1 => 2)], [k.a(3, 4), AREF_SELF]] },
  'chain' => proc { |k| [[[1]], [k.a(8, 9), k.h(1 => 2)]] },
  'hash' => proc { [[]] }
}

AREF_LIST_CALLS = {
  'to_s inspect size length empty? first last clear compact compact! reverse reverse! shift pop deconstruct ' \
  'shuffle shuffle! sample uniq uniq! sort sort! each_index each reverse_each transpose to_a initialize' => AREF_PLAIN,
  'collect! map! delete_if keep_if reject! select! filter! sort_by! index find_index rindex find rfind' => AREF_ENUM,
  'bsearch bsearch_index' => proc { [[], [AREF_YES], [AREF_NO], [AREF_TWO]] },
  '& - | difference union intersection intersect? + concat replace initialize_copy' =>
    proc { |k| [[[1, 'b']], [k.a(1, 2, 'b')], [k.a(k.a(1, 2))]] },
  'product' => proc { |k| [[], [[1, 'b']], [k.a(1, 2), k.a(3)], [k.a(5, 6), AREF_SELF]] },
  '<=> == eql?' => proc { |k| [[k.a(3, 1, 2, 1)], [[3, 1, 2, 1]], [k.a(1)], [k.a(k.a(1, 2), k.a(3, 4))]] },
  '*' => proc { |k| [[2], [','], [k.s(',')]] },
  '<< append push prepend unshift' => proc { |k| [[k.a(1)]] },
  'insert' => proc { |k| [[1, k.a(1)]] },
  'at delete_at first last rotate rotate! flatten flatten! shift pop sample' => proc { [[], [1], [2]] },
  'cycle' => proc { [[2, AREF_SELF]] },
  'fetch' => proc { [[0], [-1], [9], [9, :none], [1, AREF_SELF], [9, AREF_SELF]] },
  'fetch_values' => proc { [[0, 1], [0, AREF_SELF], [9, AREF_SELF]] },
  'dig' => proc { [[0], [1], [0, 1], [1, 0], [9, 1]] },
  'values_at' => proc { [[0, 2], [0..1, -1]] },
  'slice slice!' => proc { [[0], [1], [0, 2], [1..2]] },
  '[]=' => proc { |k| [[0, 5], [0, 2, k.a(7, 8)], [0..1, 9]] },
  'fill' => proc { [[0], [0, 1], [0, 1, 1], [AREF_SELF], [1, AREF_SELF]] },
  'assoc rassoc' => proc { [[1], [2]] },
  'index rindex delete include? member?' => proc { |k| [[1], [k.a(1, 2)], [7, AREF_SELF]] },
  'combination permutation repeated_combination repeated_permutation' => proc { [[1, AREF_SELF], [2, AREF_SELF], [2]] },
  'to_h' => proc { |k| [[], [AREF_PAIR], [proc { |x| k.a(x, 1) }]] },
  'join' => proc { |k| [[], ['-'], [k.s('-')]] },
  'pack' => proc { |k| [['C*'], [k.s('C*')], ['A2A2']] },
  'max min minmax' => proc { [[], [AREF_CMP]] },
  'sort sort!' => proc { [[], [AREF_CMP]] }
}

AREF_TABLE_CALLS = {
  'to_s inspect size length empty? clear compact compact! shift keys values to_h to_hash invert rehash to_a default ' \
  'default_proc initialize' => AREF_PLAIN,
  'each each_pair each_key each_value delete_if keep_if reject reject! select select! filter filter! transform_keys ' \
  'transform_keys! transform_values transform_values! any? all? count find map sum' => AREF_ENUM,
  'key? has_key? include? member? value? has_value? key delete assoc rassoc default' =>
    proc { [['a'], [:b], [1], [AREF_SELF]] },
  'delete' => proc { [['a'], ['x'], ['x', AREF_SELF]] },
  'fetch' => proc { [['a'], [:b], ['x'], ['x', 1], ['x', AREF_SELF]] },
  'slice!' => proc { [['a', :b], ['a']] },
  'fetch_values values_at slice except' => proc { [['a', :b], ['a'], ['a', 'x', AREF_SELF]] },
  'dig' => proc { [['a'], [:b], ['a', 1], ['t', 'u'], ['x', 1]] },
  'merge merge! update' =>
    proc do |k|
      [[], [{ 'a' => 5 }], [k.h('a' => 5, 9 => 9)], [k.h('a' => 5, :c => 6), { :b => 7 }, AREF_LAST],
       [{ 'a' => 5 }, AREF_PAIR]]
    end,
  'replace initialize_copy' => proc { |k| [[{ 1 => 2 }], [k.h(1 => 2)]] },
  '< <= == > >= eql?' =>
    proc { |k| [[{ 'a' => 1 }], [k.h('a' => 1)], [k.h('a' => 1, :b => 2)], [k.h('a' => 1, :b => 2, 9 => 9)], [k.h({})]] },
  '[]= store' => proc { |k| [['z', 1], [k.s('y'), k.a(1)]] },
  'default=' => proc { [[5]] },
  'default_proc=' => proc { [[proc { |hash, key| key }], [nil]] },
  'flatten' => proc { [[], [2]] },
  'to_proc' => proc { [[]] },
  'first' => proc { [[], [1]] },
  'deconstruct_keys' => proc { [[nil], [['a']]] }
}

AREF_TEXT_CALLS = {
  '+@ -@ ascii_only? b bytes bytesize capitalize capitalize! chars chop chop! chr clear codepoints downcase downcase! ' \
  'dump each_byte each_char each_codepoint empty? hash hex inspect intern length lstrip lstrip! next next! oct ord ' \
  'reverse reverse! rstrip rstrip! size strip strip! succ succ! swapcase swapcase! to_f to_i to_s to_str to_sym ' \
  'upcase upcase! valid_encoding? initialize scrub' => AREF_PLAIN,
  'lines each_line chomp chomp!' => AREF_CHARS,
  '%' => proc { |k| [[1], [k.a(1, 2)], [k.h(:a => 1)]] },
  '*' => proc { [[2]] },
  '+ << <=> == concat append_as_bytes eql? casecmp casecmp? prepend replace initialize_copy start_with? end_with? ' \
  'include? delete_prefix delete_prefix! delete_suffix delete_suffix! count delete delete! squeeze squeeze! partition ' \
  'rpartition byteindex byterindex index rindex' => proc { |k| [['l'], [k.s('he')], [k.s('hello')], ['x']] },
  '=~ match match?' => proc { AREF_RE.call('l+', '(l)(o)').map { |re| [re] } },
  'split' => proc { |k| [[], ['l'], [k.s('l')], ['l', 2]] + AREF_RE.call('l').map { |re| [re] } },
  'scan' => proc { |k| [['l'], [k.s('l')]] + AREF_RE.call('(l)(o)', 'l').map { |re| [re, AREF_SELF] } },
  'sub sub! gsub gsub!' =>
    proc do |k|
      [['l', 'x'], [k.s('l'), k.s('x')], ['l', AREF_SELF]] +
        AREF_RE.call('(l)').map { |re| [[re, k.s("\\1x")], [re, AREF_SELF]] }.flatten(1)
    end,
  'tr tr! tr_s tr_s!' => proc { |k| [['l', 'x'], [k.s('a-l'), k.s('A-L')]] },
  'center ljust rjust' => proc { |k| [[12], [12, k.s('ab')]] },
  'slice slice!' => proc { |k| [[0], [1, 2], [0..2], ['l'], [k.s('l')]] + AREF_RE.call('l+').map { |re| [re] } },
  '[]=' => proc { |k| [[0, 'x'], [0, 2, k.s('y')], ['l', 'z'], [k.s('l'), 'z']] },
  'insert' => proc { |k| [[1, k.s('x')]] },
  'byteslice' => proc { [[0], [1, 2], [0..2]] },
  'bytesplice' => proc { |k| [[0, 2, k.s('x')], [0..1, 'y']] },
  'getbyte' => proc { [[0]] },
  'setbyte' => proc { [[0, 65]] },
  'sum' => proc { [[]] },
  'to_i' => proc { [[], [16]] },
  'upto' => proc { |k| [[k.s('hellr'), AREF_SELF], ['3abf', AREF_SELF], [k.s('3abf')]] },
  'unpack unpack1' => proc { |k| [['C*'], [k.s('a2')]] },
  'between? clamp' => proc { |k| [['a', 'z'], [k.s('a'), k.s('b')]] },
  '< <= > >=' => proc { |k| [['hello'], [k.s('a')]] }
}

# Not called: [] itself, the functions behind other methods (__name), the names
# under which mruby-onig-regexp keeps the methods of String that it replaces,
# and the method that mruby calls when an object gets a singleton method.
AREF_LEFT_OUT = proc do |name|
  name == '[]' || name.start_with?('__') || name == 'singleton_method_added' ||
    ['onig_regexp_', 'old_', 'string_'].any? { |prefix| name.start_with?(prefix) }
end

aref_out = []
aref_count = 0
aref_kits = [ArefKit.new(ArefList, ArefTable, ArefText), ArefKit.new(ArefListRaising, ArefTableRaising, ArefTextRaising)]
[
  ['Array', Array, [AREF_LIST_CALLS, AREF_ENUM_CALLS], [Enumerable],
   proc { |k| [k.a(3, 1, 2, 1), k.a(k.a(1, 2), k.a(3, 4)), k.a('b', k.s('a')), k.a] }],
  ['Hash', Hash, [AREF_TABLE_CALLS, AREF_ENUM_CALLS], [Enumerable],
   proc { |k| [k.h('a' => 1, :b => 2), k.h('a' => k.a(1, 2), 't' => k.h('u' => 3)), k.h({})] }],
  ['String', String, [AREF_TEXT_CALLS], [Comparable], proc { |k| [k.s('hello'), k.s('3abc'), k.s("a%d\n%<a>d"), k.s('')] }]
].each do |label, klass, tables, modules, receivers|
  names = [klass, *modules].map { |m| m.instance_methods(false) }.flatten.map { |name| name.to_s }.uniq.sort
  names.each do |name|
    next if AREF_LEFT_OUT.call(name)

    makers = tables.map { |table| table.select { |list, _| list.split(' ').include?(name) }.map { |_, maker| maker } }.flatten
    if makers.empty?
      aref_out << "#{label}##{name}: no arguments"
      next
    end
    aref_count += 1
    plain, raising = aref_kits.map do |kit|
      results = []
      receivers.call(kit).each_index do |i|
        makers.each do |maker|
          maker.call(kit).each_index do |j|
            srand(1)
            results << kit.call(receivers.call(kit)[i], name, maker.call(kit)[j])
          end
        end
      end
      results
    end
    aref_out << "#{label}##{name}: raises" if plain.all? { |result| result.start_with?('raise') }
    plain.each_index do |i|
      next if plain[i] == raising[i]

      aref_out << "#{label}##{name}: #{plain[i]} | #{raising[i]}"
      break
    end
  end
end
aref_out << "#{aref_count} methods"
GC.enable
Nginx.rputs aref_out.join("\n")
