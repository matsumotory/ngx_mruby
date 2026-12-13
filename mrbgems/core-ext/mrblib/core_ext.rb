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
  # leave a block that a C function called). The elements are read and
  # written with the private methods __core_* of src/core_ext.c, which a
  # subclass that overrides [], []=, size or include? does not change.

  private

  def __block_initialize(size = 0, _obj = nil, &block)
    size = __core_init_size(size)
    i = 0
    while i < size
      __core_set(i, block.call(i))
      i += 1
    end
    self
  end

  def __block_index(&block)
    i = 0
    while i < __core_len
      return i if block.call(__core_at(i))

      i += 1
    end
    nil
  end

  def __block_delete(obj, &block)
    len = __core_len
    deleted = __core_delete(obj)
    return deleted if __core_len != len

    block.call(obj)
  end
end
