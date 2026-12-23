module ConstLookupB
  def self.level
    LEVEL
  end
end
Nginx.rputs "b:#{ConstLookupB.level};"
