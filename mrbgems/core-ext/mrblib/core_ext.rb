# Methods of the core classes of mruby 4.1 that ngx_mruby changes, so that
# they give what Ruby gives.

class Exception
  # The message of an exception is what its to_s returns, as in Ruby, so a
  # class that defines to_s gives its message with it. In mruby 4.1, message
  # is the to_s of Exception, which a class does not change.
  def message
    to_s
  end
end

class Array
  # Array.new, index and delete with a block: src/core_ext.c continues the
  # call here, so that the block can wait in Nginx::Async (a fiber cannot
  # leave a block that a C function called).

  def __block_initialize(size = 0, _obj = nil, &block)
    raise TypeError, "no implicit conversion of #{size.class} into Integer" unless size.respond_to?(:to_int)

    size = size.to_int
    raise ArgumentError, 'negative array size' if size < 0

    clear
    i = 0
    while i < size
      self[i] = block.call(i)
      i += 1
    end
    self
  end

  def __block_index(&block)
    i = 0
    while i < size
      return i if block.call(self[i])

      i += 1
    end
    nil
  end

  def __block_delete(obj, &block)
    return delete(obj) if include?(obj)

    block.call(obj)
  end
end
