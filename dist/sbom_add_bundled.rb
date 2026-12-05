# Add what ngx_http_mruby_module.so links statically, and the module
# itself, to the SPDX SBOM of an image.
#
#   ruby dist/sbom_add_bundled.rb SBOM_IN BUNDLED_JSON SBOM_OUT
#
# The SBOM that syft makes from an image (SPDX JSON, anchore/sbom-action)
# lists the packages of the base image, but not mruby, NDK, the
# third-party mrbgems and hiredis, which are compiled into the modules:
# no package database of the image names them (checked on 2026-12-06 with
# an image of dist/Dockerfile). BUNDLED_JSON is bundled_sources.json of the
# source tarball (dist/make_tarball.sh), which the image also carries in
# /usr/share/doc/ngx_mruby/. Each of its entries becomes a package, with
# the repository and the commit (or the version) of the source and its
# declared license, and the document gets a package for ngx_mruby itself
# that CONTAINS them. The gems of mruby's test build
# (mruby/build/repos/test/), which build the tools of the suite and are not
# linked into the modules, are left out.

require 'json'

abort 'usage: ruby dist/sbom_add_bundled.rb SBOM_IN BUNDLED_JSON SBOM_OUT' unless ARGV.size == 3
sbom = JSON.parse(File.read(ARGV[0]))
bundled = JSON.parse(File.read(ARGV[1]))
abort "#{ARGV[0]} is not an SPDX 2 document" unless sbom['spdxVersion'].to_s.start_with?('SPDX-2.')

def github_purl(repository, version)
  m = %r{\Ahttps://github\.com/([^/]+)/([^/]+?)(\.git)?\z}.match(repository)
  return nil unless m && version

  { 'referenceCategory' => 'PACKAGE-MANAGER', 'referenceType' => 'purl',
    'referenceLocator' => "pkg:github/#{m[1]}/#{m[2]}@#{version}" }
end

def package(id, name, repository, version, license, comment)
  location = repository ? (version ? "git+#{repository}@#{version}" : repository) : 'NOASSERTION'
  {
    'name' => name,
    'SPDXID' => id,
    'versionInfo' => version || 'NOASSERTION',
    'downloadLocation' => location,
    'filesAnalyzed' => false,
    'licenseConcluded' => 'NOASSERTION',
    'licenseDeclared' => license || 'NOASSERTION',
    'copyrightText' => 'NOASSERTION',
    'externalRefs' => [github_purl(repository, version)].compact,
    'comment' => comment
  }
end

packages = sbom['packages'] ||= []
relationships = sbom['relationships'] ||= []
root_id = 'SPDXRef-Package-ngx-mruby-module'
packages << package(root_id, 'ngx_mruby', 'https://github.com/matsumotory/ngx_mruby',
                    bundled.fetch('commit'), 'MIT',
                    "ndk_http_module.so and ngx_http_mruby_module.so in /usr/lib/nginx/modules/, " \
                    "version #{bundled.fetch('ngx_mruby')}")
relationships << { 'spdxElementId' => 'SPDXRef-DOCUMENT', 'relationshipType' => 'DESCRIBES',
                   'relatedSpdxElement' => root_id }
linked = bundled.fetch('bundled').reject { |b| b.fetch('path').start_with?('mruby/build/repos/test/') }
linked.each_with_index do |b, i|
  id = "SPDXRef-Package-ngx-mruby-bundled-#{i}"
  name = File.basename(b.fetch('path')).sub(/\.tar\.gz\z/, '')
  version = b['commit'] || b['version']
  packages << package(id, name, b['repository'], version, b['license'],
                      "compiled into the modules; #{b.fetch('path')} of the source tarball" \
                      "#{b['version'] && b['commit'] ? ", version #{b['version']}" : ''}")
  relationships << { 'spdxElementId' => root_id, 'relationshipType' => 'CONTAINS',
                     'relatedSpdxElement' => id }
end
File.write(ARGV[2], JSON.pretty_generate(sbom) + "\n")
puts "sbom_add_bundled.rb: #{linked.size + 1} packages added to #{ARGV[2]}"
