# The methods that mruby 3.3 had in Ruby, or whose difference from mruby 4.1 is
# shorter in Ruby than in C.

class Exception
  # A class that defines to_s gives its message with it.
  def message
    to_s
  end
end

class Numeric
  # mruby 4.1 has these for Integer only, and only with an Integer as the mask.
  def allbits?(mask)
    (self & mask) == mask
  end

  def anybits?(mask)
    (self & mask) != 0
  end

  def nobits?(mask)
    (self & mask) == 0
  end
end

class Integer
  [:allbits?, :anybits?, :nobits?].each { |name| remove_method(name) if instance_methods(false).include?(name) }

  # 1.step(3.0) counts in Float.
  alias __core_step step
  def step(num = nil, step = 1, &block)
    return __core_step(num, step, &block) if !block || !(Float === num) || Float === step

    to_f.step(num, step, &block)
    self
  end
end

class Array
  # sort and sort! with a block keep the order of the elements that the block
  # calls equal. The heap sort of mruby 4.1 does not.
  alias __core_sort! sort!
  def sort!(&block)
    return __core_sort! if !block && __sort_in_core?

    width = 1
    from = Array.new(self)
    n = from.size
    while width < n
      to = []
      left = 0
      while left < n
        mid = left + width
        mid = n if mid > n
        right = mid + width
        right = n if right > n
        i = left
        j = mid
        while i < mid && j < right
          a = from[i]
          b = from[j]
          cmp = block ? block.call(a, b) : a <=> b
          raise ArgumentError, "comparison of #{a.inspect} and #{b.inspect} failed" if cmp.nil?

          if cmp <= 0
            to << a
            i += 1
          else
            to << b
            j += 1
          end
        end
        to.concat(from.slice(i, mid - i)) if i < mid
        to.concat(from.slice(j, right - j)) if j < right
        left = right
      end
      from = to
      width *= 2
    end
    replace(from)
  end

  # nil is every level, as no argument is. Array#last(nil) is in src/string.c.
  if instance_methods(false).include?(:flatten)
    alias __core_flatten flatten
    def flatten(level = nil)
      level.nil? ? __core_flatten : __core_flatten(level)
    end

    alias __core_flatten! flatten!
    def flatten!(level = nil)
      level.nil? ? __core_flatten! : __core_flatten!(level)
    end
  end

  # With a block, the result of a subclass is an Array, as it is without one.
  if instance_methods(false).include?(:__uniq)
    def uniq(&block)
      return __uniq unless block

      ary = Array.new(self)
      ary.uniq!(&block)
      ary
    end
  end

  # Array.new, index and delete with a block: src/array.c continues here, so that
  # the block can wait in Nginx::Async.
  def __block_initialize(size = 0, _obj = nil, &block)
    size = Integer.__ensure(size)
    clear
    self[size - 1] = nil if size > 0
    i = 0
    while i < size
      self[i] = block.call(i)
      i += 1
    end
    self
  end

  def __block_index(_obj = nil, &block)
    i = 0
    n = size
    while i < n
      return i if block.call(slice(i))

      i += 1
    end
    nil
  end

  def __block_delete(obj, &block)
    found = false
    while (i = index(obj))
      delete_at(i)
      found = true
    end
    found ? obj : block.call(obj)
  end

  # As Enumerable#find and #sort_by, these go through each, which a subclass can
  # define.
  [:find, :sort_by].each { |name| remove_method(name) if instance_methods(false).include?(name) }

  # Elements of one of these classes that are equal cannot be told apart.
  def __sort_in_core?
    c = first.class
    return false unless c == Integer || c == String || c == Float || c == Array || c == Symbol

    all? { |e| e.class == c }
  end
end

module Enumerable
  if instance_methods(false).include?(:sort_by)
    def sort_by(&block)
      return to_enum(:sort_by) unless block

      keys = []
      elems = []
      each_with_index do |e, i|
        elems << e
        keys << [block.call(e), i]
      end
      keys.sort! if keys.size > 1
      keys.map { |_, i| elems[i] }
    end
  end
end

class Hash
  # Any object with a method `call` can be the default proc, such as a Method.
  alias __core_default_proc= default_proc=
  def default_proc=(callable)
    callable = __call_proc(callable) unless callable.nil? || Proc === callable
    self.__core_default_proc = callable
  end

  def __call_proc(callable)
    proc { |hash, key| callable.call(hash, key) }
  end
end

class String
  # A character of UTF-8 is one element, although size and [] count bytes:
  # mruby-onig-regexp splits here.
  alias __core_chars chars
  def chars(&block)
    ary = include?("\0") ? __core_chars : split('')
    return ary unless block

    ary.each(&block)
    self
  end

  # With MRB_UTF8_STRING, size and [] count characters.
  if "\u3042".size == 1
    # The index is one of a character.
    def insert(index, str)
      return self << str if index == -1

      index += 1 if index < 0
      self[index, 0] = str
      self
    end

    # All positions are in bytes, and an empty pattern matches between two
    # characters.
    def __gsub(*args, &block)
      pattern, replace = args
      return __core_gsub(*args, &block) unless String === pattern && (args.size == 2 || (block && args.size == 1))

      block = nil if args.size == 2
      result = []
      offset = 0
      while (found = byteindex(pattern, offset))
        result << byteslice(offset, found - offset)
        offset = found + pattern.bytesize
        result << (block ? block.call(pattern).to_s : __sub_replace(replace, pattern, found))
        next unless pattern.empty?
        break if offset == bytesize

        char = byteslice(offset, 4)[0]
        result << char
        offset += char.bytesize
      end
      result << byteslice(offset, bytesize - offset) if offset < bytesize
      result.join
    end

    def __sub(*args, &block)
      pattern, replace = args
      return __core_sub(*args, &block) unless String === pattern && (args.size == 2 || (block && args.size == 1))

      found = byteindex(pattern)
      return dup unless found

      block = nil if args.size == 2
      result = [byteslice(0, found)]
      offset = found + pattern.bytesize
      result << (block ? block.call(pattern).to_s : __sub_replace(replace, pattern, found))
      result << byteslice(offset, bytesize - offset) if offset < bytesize
      result.join
    end

    # mruby-onig-regexp keeps the methods for a pattern that is a String under
    # the names string_gsub and string_sub, when the build names it before this
    # gem.
    [:gsub, :sub].each do |name|
      kept = :"string_#{name}"
      kept = name unless instance_methods(false).include?(kept)
      alias_method :"__core_#{name}", kept
      alias_method kept, :"__#{name}"
    end
  end
end

if Object.const_defined?(:File) && File.respond_to?(:expand_path)
  class File
    class << self
      alias __core_expand_path expand_path
      def expand_path(path, default_dir = nil)
        default_dir.nil? ? __core_expand_path(path) : __core_expand_path(path, default_dir)
      end
    end
  end
end

if Object.const_defined?(:Complex)
  class Complex
    # A division by zero gives infinite parts, as it does in Ruby.
    alias __core_fdiv fdiv
    def fdiv(numeric)
      return __core_fdiv(numeric) unless numeric == 0

      Complex(real.to_f / numeric, imaginary.to_f / numeric)
    end
  end
end
