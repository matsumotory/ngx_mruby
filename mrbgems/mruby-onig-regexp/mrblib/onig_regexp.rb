class OnigRegexp
  # The expressions that compile has made. The compiler calls it for each
  # literal, also for one with a value in it (/#{value}/), so that each value
  # can add an expression: the oldest ones go when there are more than 4096, or
  # when their sources have more than 1 MB.
  @memo = {}
  @memo_bytes = 0

  # ISO 15.2.15.6.1
  def self.compile(*args)
    as = args.to_s
    regexp = @memo[as]
    return regexp if regexp

    regexp = self.new(*args)
    @memo_bytes += as.bytesize
    until @memo.empty? || (@memo.size < 4096 && @memo_bytes <= 1_048_576)
      @memo_bytes -= @memo.shift[0].bytesize
    end
    @memo[as] = regexp
  end

  # ISO 15.2.15.6.3
  def self.last_match
    @last_match
  end

  def self.last_match=(match)
    @last_match = match
  end

  # True when +obj+ is usable as a regexp argument. This accepts both
  # OnigRegexp and the (possibly distinct) core Regexp, since another Regexp
  # implementation may define the Regexp constant when built alongside.
  def self.regexp_arg?(obj)
    obj.is_a?(OnigRegexp) || obj.is_a?(Regexp)
  end

  # Run the block while preserving OnigRegexp.last_match around it, so that
  # mutating helpers (e.g. String#slice!) do not clobber the last match.
  def self.preserving_last_match
    lm = last_match
    yield
  ensure
    self.last_match = lm
  end

  # ISO 15.2.15.7.2
  def initialize_copy(other)
    initialize(other.source, other.options)
  end

  # ISO 15.2.15.7.4
  def ===(str)
    not self.match(str).nil?
  rescue TypeError
    false
  end

  # ISO 15.2.15.7.5
  def =~(str)
    m = self.match(str)
    m ? m.begin(0) : nil
  end

  # ISO 15.2.15.7.8
  attr_reader :source
end

class OnigMatchData
  def named_captures(symbolize_names: false)
    names.to_h do |name|
      n = symbolize_names ? name.to_sym : name
      [n, self[n]]
    end
  end

  def names
    regexp.names
  end
end

class String
  # ISO 15.2.10.5.5
  def =~(a)
    unless a.is_a?(OnigRegexp)
      begin
        return a =~ self unless a.class.to_s == 'String'
        a = Regexp.new(a.to_s)
      rescue
        return false
      end
    end
    # A search that ends with an error raises it: false would say that the
    # expression does not match.
    a =~ self
  end

  # ISO 15.2.10.5.27
  def match(re, pos=0, &block)
    # a String is the source of an expression, as in CRuby
    re = OnigRegexp.new(re) if re.is_a?(String)
    re.match(self, pos, &block)
  end


  # redefine methods with oniguruma regexp version
  %i[sub gsub split scan].each do |v|
    alias_method :"string_#{v}", v if method_defined?(v)
    alias_method v, :"onig_regexp_#{v}"
  end

  alias_method :match?, :onig_regexp_match?

  alias_method :old_slice, :slice
  alias_method :old_square_brancket, :[]
  alias_method :old_square_brancket_equal, :[]=

  def [](*args)
    return old_square_brancket(*args) unless OnigRegexp.regexp_arg?(args[0])

    if args.size == 2
      match = args[0].match(self)
      if match
        if args[1] == 0
          str = match[0]
        else
          str = match.captures[args[1] - 1]
        end
        return str
      end
    end

    match_data = args[0].match(self)
    if match_data
      result = match_data.to_s
      return result
    end
  end

  alias_method :slice, :[]

  def []=(*args)
    return old_square_brancket_equal(*args) unless OnigRegexp.regexp_arg?(args[0])

    n_args = args.size
    case n_args
    when 2
      match = args[0].match(self)
      beg = match.begin(0)
      self[beg, match.end(0) - beg] = args[1]
    when 3
      match = args[0].match(self)
      n = args[1]
      beg = match.begin(n)
      self[beg, match.end(n) - beg] = args[2]
    else
      raise ArgumentError, "wrong number of arguments (#{n_args} for 2..3)"
    end

    self
  end

  def slice!(*args)
    if args.size < 2
      result = slice(*args)
      nth = args[0]

      if OnigRegexp.regexp_arg?(nth)
        OnigRegexp.preserving_last_match { self[nth] = '' if result }
      else
        self[nth] = '' if result
      end
    else
      result = slice(*args)

      nth = args[0]
      len = args[1]

      if OnigRegexp.regexp_arg?(nth)
        OnigRegexp.preserving_last_match { self[nth, len] = '' if result }
      else
        self[nth, len] = '' if result && nth != self.size
      end
    end

    result
  end

  alias_method :old_index, :index

  def index(pattern, pos=0)
    if OnigRegexp.regexp_arg?(pattern)
      str = self[pos..-1]
      if str
        if num = (pattern =~ str)
          if pos < 0
            num += self.size
          end
          return num + pos
        end
      end
      nil
    else
      self.old_index(pattern, pos)
    end
  end

  # The methods of mruby ask with #byteindex whether the pattern is there, and
  # it takes no Regexp.
  alias_method :string_sub!, :sub!

  def sub!(*args, &block)
    return string_sub!(*args, &block) unless OnigRegexp === args[0] || Regexp === args[0]
    raise FrozenError, "can't modify frozen String" if frozen?
    str = self.sub(*args, &block)
    return nil unless self.index(args[0])
    self.replace(str)
  end

  alias_method :string_gsub!, :gsub!

  def gsub!(*args, &block)
    return string_gsub!(*args, &block) unless OnigRegexp === args[0] || Regexp === args[0]
    raise FrozenError, "can't modify frozen String" if frozen?
    return to_enum(:gsub!, *args) if args.length == 1 && !block
    str = self.gsub(*args, &block)
    return nil unless self.index(args[0])
    self.replace(str)
  end
end

module Kernel
  def =~(_)
    nil
  end
end

Regexp = OnigRegexp unless Object.const_defined?(:Regexp)
MatchData = OnigMatchData unless Object.const_defined? :MatchData

# This is based on https://github.com/masamitsu-murase/mruby-hs-regexp
