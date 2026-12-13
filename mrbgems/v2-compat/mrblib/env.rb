class << ENV
  # iij/mruby-env had to_hash and no to_h; the core gem has to_h only.
  def to_hash
    to_h
  end
end
