# The download of the nginx and OpenSSL sources by build.sh and test.sh
# (fetch_source.sh): a source whose SHA-256 is in the table is built only
# when the download has it, and a source of another version is built after a
# line that says that it was not checked. _source_download.sh runs the two
# scripts up to nginx's configure, without network, and lists the keys of its
# output.

t = SimpleTest.new "ngx_mruby test: the download of the nginx and OpenSSL sources"

def source_download(script, name, content, https = 'on', wget = 'wget')
  result = {}
  `sh test/t/cases/_source_download.sh #{script} #{name} #{content} #{https} #{wget} 2>&1`.split("\n").each do |line|
    key, value = line.split('=', 2)
    result[key] = value
  end
  result
end

NGINX_URL = 'nginx.org/download'
OPENSSL_URL = 'www.openssl.org/source'

%w[build.sh test.sh].each do |script|
  t.assert("source download - #{script} stops when the SHA-256 of nginx is not the one of the table", script) do
    r = source_download(script, 'nginx-1.31.11', 'other')
    t.assert_equal 'no', r['configured']
    t.assert_equal 'no', r['extracted']
    t.assert_equal '1', r['exit']
    t.assert_equal "https://#{NGINX_URL}/nginx-1.31.11.tar.gz", r['urls']
    t.assert_equal '', r['left']
    t.assert_include r['message'], 'the SHA-256 of nginx-1.31.11.tar.gz is '
  end

  t.assert("source download - #{script} builds nginx when its SHA-256 is the one of the table", script) do
    r = source_download(script, 'nginx-1.31.11', 'known')
    t.assert_equal 'yes', r['configured']
    t.assert_equal 'yes', r['extracted']
    t.assert_equal "https://#{NGINX_URL}/nginx-1.31.11.tar.gz", r['urls']
    t.assert_equal 'fetch_source.sh: nginx-1.31.11.tar.gz has the SHA-256 of the table', r['message']
  end

  t.assert("source download - #{script} builds a version of nginx that is not in the table, and says so", script) do
    r = source_download(script, 'nginx-1.29.0', 'other')
    t.assert_equal 'yes', r['configured']
    t.assert_equal 'yes', r['extracted']
    t.assert_equal "https://#{NGINX_URL}/nginx-1.29.0.tar.gz", r['urls']
    t.assert_equal 'fetch_source.sh: nginx-1.29.0.tar.gz is not in the table of SHA-256 sums: it was not checked', r['message']
  end
end

t.assert('source download - without https, a version of the table comes over http and is checked', 'build.sh') do
  urls = "https://#{NGINX_URL}/nginx-1.30.9.tar.gz http://#{NGINX_URL}/nginx-1.30.9.tar.gz"
  r = source_download('build.sh', 'nginx-1.30.9', 'known', 'off')
  t.assert_equal urls, r['urls']
  t.assert_equal 'yes', r['configured']
  t.assert_include r['message'], 'nginx-1.30.9.tar.gz has the SHA-256 of the table'

  r = source_download('build.sh', 'nginx-1.30.9', 'other', 'off')
  t.assert_equal urls, r['urls']
  t.assert_equal 'no', r['configured']
  t.assert_equal 'no', r['extracted']
  t.assert_equal '1', r['exit']
end

t.assert('source download - without https, http also with a wget whose --help names only --hsts', 'build.sh') do
  # wget2, which is the wget of Fedora
  r = source_download('build.sh', 'nginx-1.30.9', 'known', 'off', 'wget2')
  t.assert_equal "https://#{NGINX_URL}/nginx-1.30.9.tar.gz http://#{NGINX_URL}/nginx-1.30.9.tar.gz", r['urls']
  t.assert_equal 'yes', r['configured']
  t.assert_include r['message'], 'nginx-1.30.9.tar.gz has the SHA-256 of the table'
end

t.assert('source download - without https, a version that is not in the table is not downloaded', 'build.sh') do
  r = source_download('build.sh', 'nginx-1.29.0', 'other', 'off')
  t.assert_equal "https://#{NGINX_URL}/nginx-1.29.0.tar.gz", r['urls']
  t.assert_equal 'no', r['configured']
  t.assert_equal 'no', r['extracted']
  t.assert_equal '1', r['exit']
end

t.assert('source download - without https, the OpenSSL source is not downloaded', 'build.sh') do
  # http://www.openssl.org redirects to https.
  r = source_download('build.sh', 'openssl-1.1.1w', 'known', 'off')
  t.assert_equal "https://#{OPENSSL_URL}/openssl-1.1.1w.tar.gz", r['urls']
  t.assert_equal 'no', r['configured']
  t.assert_equal 'no', r['extracted']
  t.assert_equal '1', r['exit']
  t.assert_equal 'fetch_source.sh: openssl-1.1.1w.tar.gz could not be downloaded over https', r['message']
end

t.assert('source download - build.sh checks the OpenSSL source of OPENSSL_SRC_VERSION', 'build.sh') do
  r = source_download('build.sh', 'openssl-1.1.1w', 'other')
  t.assert_equal 'no', r['configured']
  t.assert_equal 'no', r['extracted']
  t.assert_equal '1', r['exit']
  t.assert_equal "https://#{OPENSSL_URL}/openssl-1.1.1w.tar.gz", r['urls']

  r = source_download('build.sh', 'openssl-1.1.1w', 'known')
  t.assert_equal 'yes', r['configured']
  t.assert_equal 'yes', r['extracted']

  r = source_download('build.sh', 'openssl-3.0.0', 'other')
  t.assert_equal 'yes', r['configured']
  t.assert_include r['message'], 'openssl-3.0.0.tar.gz is not in the table of SHA-256 sums'
end

# The versions of .github/workflows/test.yml: the quoted strings of the
# lines of NGINX_VERSION, and the values of OPENSSL_SRC_VERSION.
def source_download_ci_names
  names = []
  File.read('.github/workflows/test.yml').split("\n").each do |line|
    nginx = line.split('"NGINX_VERSION": ', 2)[1]
    if nginx
      list = nginx.start_with?('[') ? nginx.split(']')[0] : nginx.split(',')[0]
      list.split('"').each { |v| names << "nginx-#{v}" if v.split('.').size == 3 }
    end
    openssl = line.split('OPENSSL_SRC_VERSION', 2)[1].to_s
    openssl = openssl[1..-1].to_s if openssl.start_with?('"')
    next unless openssl.start_with?(': ')
    version = openssl[2..-1].split(',')[0].to_s.split('}')[0].to_s.split('"').join.strip
    names << "openssl-#{version}" if version.split('.').size == 3 && version[0].to_i.to_s == version[0]
  end
  names.uniq
end

t.assert('source download - the table has every version that CI builds', '.github/workflows/test.yml') do
  names = source_download_ci_names
  t.assert_true names.any? { |n| n.start_with?('nginx-') }
  t.assert_true names.any? { |n| n.start_with?('openssl-') }
  table = File.read('fetch_source.sh').split("\n").map { |l| l.split('  ', 2)[1] }
  t.assert_equal [], names.reject { |n| table.include?("#{n}.tar.gz") }
end

t.report
