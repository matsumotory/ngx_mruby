# The hook script of test/conf/conf.d/161-digest-values.conf. The query names
# the check. The answer has one line for each algorithm: its name and the
# value, or NotImplementedError.

names = [:MD5, :RMD160, :SHA1, :SHA256, :SHA384, :SHA512].select { |name| Digest.const_defined?(name) }
text = "what do ya want for nothing?"

check = case Nginx::Request.new.args
when "hexdigest"
  ->(digest) { digest.hexdigest("abc") }
when "hexdigest-twice"
  lambda do |digest|
    d = digest.new.update("ab")
    first = d.hexdigest
    [d.hexdigest == first, d.update("c").hexdigest == digest.hexdigest("abc"),
     d.digest!.size == d.digest_length, d.hexdigest == digest.hexdigest("")].join(" ")
  end
when "hmac"
  ->(digest) { Digest::HMAC.hexdigest(text, "Jefe", digest) }
when "hmac-twice"
  lambda do |digest|
    h = Digest::HMAC.new("Jefe", digest)
    h.update(text[0, 16])
    first = h.hexdigest
    again = [h.hexdigest, h.digest.unpack("H*")[0], h.hexdigest].all? { |value| value == first }
    h.update(text[16..-1])
    whole = Digest::HMAC.hexdigest(text, "Jefe", digest)
    [again, h.hexdigest == whole, h.hexdigest == whole].join(" ")
  end
end

names.each do |name|
  value = begin
    check.call(Digest.const_get(name))
  rescue NotImplementedError
    "NotImplementedError"
  end
  Nginx.rputs "#{name} #{value}\n"
end
