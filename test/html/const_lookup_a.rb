module ConstLookupA
  def self.level
    LEVEL
  end
end
Nginx.rputs "a:#{ConstLookupA.level};"
