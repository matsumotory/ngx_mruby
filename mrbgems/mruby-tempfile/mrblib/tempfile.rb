# -*- coding: utf-8 -*-

class Tempfile < File
  def initialize(basename, tempdir = Dir::tmpdir)
    @deleted = false
    @basename = basename
    @perm = 0600

    tries = 0
    begin
      @path = make_tmpname(basename, tempdir)
      # makes the file, and does not open one that is there
      super(@path, File::RDWR | File::CREAT | File::EXCL, @perm)
    rescue Errno::EEXIST
      tries += 1
      raise if tries == 100
      retry
    end
    # removes the file when the GC frees this object
    @entity = TempfilePath.new(@path)
  end

  def make_tmpname(basename, tempdir, n=nil)
    t = Time.now
    ymd = sprintf("%04d%02d%02d", t.year, t.month, t.day)
    pid = Tempfile._getpid

    rand_str = ''
    rand_str += rand(0x7fff).to_s(36) while rand_str.size < 7
    rand_str = rand_str[0, 7]

    if Array === basename
      prefix = basename[0]
      suffix = basename[1]
    elsif String === basename
      prefix = basename
      suffix = nil
    else
      raise ArgumentError, "basename is invalied."
    end

    path = "#{tempdir}/#{prefix}#{ymd}-#{pid}-#{rand_str}"
    path += "-#{n}" if n
    path += "-#{suffix}" if suffix

    path
  end

  def close(real=false)
    super()
    delete if real

    nil
  end

  def close!
    close(true)
  end

  def delete
    File.delete(@path)
    @deleted = true

    self
  end

  alias :unlink :delete

  def deleted?
    @deleted
  end

  def size
    File.size(@path)
  end

  alias :length :size

  def path
    deleted? ? nil : @path
  end

  def inspect
    ret = "<#{self.class}:#{@path}"
    ret += " (closed)" if closed?
    ret += ">"

    ret
  end

end
