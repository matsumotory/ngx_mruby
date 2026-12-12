# Code that the parser of mruby 3.3 accepts and the one of mruby 4.1 does not,
# or reads in another way. test/t/cases/mruby3_compat.rb evaluates this file in
# a handler, and names it in a configuration for nginx -t.
class Mruby3CompatSyntax
  def constant
    LIMIT = 10 unless self.class.const_defined?(:LIMIT)
    LIMIT
  end

  def constants
    FIRST, SECOND = 1, 2
    FIRST + SECOND
  end

  def interpolation
    @id = 5
    "Ticket #@id, #{@id}, #$id, #@@id"
  end

  def regexp
    [/^#$/ =~ '#', /#$/ =~ 'a#', /#@id/ =~ 'a #@id'].join(',')
  end

  def words
    @id = 5
    [:"a#@id", *%W[b#@id c]].join(',')
  end

  def heredoc
    @id = 5
    <<-TEXT
      #@id #{@id}
    TEXT
  end
end

next if Nginx.module_name.empty?

c = Mruby3CompatSyntax.new
Nginx.rputs [c.constant, c.constants, c.interpolation, c.regexp, c.words, c.heredoc.strip].join("\n")
