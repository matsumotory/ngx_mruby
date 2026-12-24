#!/usr/bin/env ruby
# Tests of what publishes the images and the source tarball of a 3.x
# release: ruby .github/scripts/test_release_workflows.rb
#
# They run the shell of the steps as images.yml and tarball.yml have it, and
# image_rebuilds.sh, with fake docker, gh and curl, which keep the
# registries and the answers of the GitHub API in one file. Nothing leaves
# the machine. Needs Ruby 3.0 or later with minitest, bash 4 or newer, git
# and jq.

require 'digest'
require 'fileutils'
require 'json'
require 'open3'
require 'tmpdir'
require 'yaml'

REPO = 'matsumotory/ngx_mruby'.freeze

# The registries (hub: library/nginx, ghcr: the package) and the answers of
# the API, in the file that FAKE_STATE names.
class State
  attr_reader :data

  def initialize(path)
    @path = path
    @data = File.exist?(path) ? JSON.parse(File.read(path)) : { 'hub' => {}, 'ghcr' => {}, 'api' => {} }
  end

  def save
    File.write(@path, JSON.generate(@data))
  end

  # Stores a manifest, an index or a config, and gives its digest.
  def put(registry, object)
    digest = "sha256:#{Digest::SHA256.hexdigest(JSON.generate(object))}"
    @data[registry][digest] = object
    digest
  end

  def tag(registry, name, digest)
    @data[registry][name] = digest
  end

  # The digest that a tag or a digest names, or nil.
  def digest(registry, ref)
    ref.start_with?('sha256:') ? ref : @data[registry][ref]
  end

  def image(registry, config)
    put(registry, 'config' => { 'digest' => put(registry, 'config' => config) })
  end

  def index(registry, digests)
    put(registry, 'manifests' => digests.zip(%w[amd64 arm64]).map do |digest, arch|
      { 'digest' => digest, 'platform' => { 'os' => 'linux', 'architecture' => arch } }
    end)
  end
end

# The commands that the steps and the script run. A command that they do not
# know fails.
module Fake
  module_function

  def docker(state, args)
    case args
    in ['login', *] then $stdin.read
    in ['buildx', 'imagetools', 'inspect', ref, '--format', format]
      registry, name = ref.start_with?('nginx:') ? ['hub', ref.delete_prefix('nginx:')] : ['ghcr', ref.split(':').last]
      digest = state.digest(registry, name) or abort "docker: #{ref}: not found"
      if format == '{{json .Manifest}}'
        puts JSON.generate('digest' => digest)
      else
        manifest = state.data[registry][state.data[registry][digest]['manifests'][0]['digest']]
        puts JSON.generate('linux/amd64' => state.data[registry][manifest['config']['digest']])
      end
    in ['buildx', 'imagetools', 'create', *rest]
      tags, sources = rest.partition.with_index { |a, i| a != '-t' && i.positive? && rest[i - 1] == '-t' }
      list = state.index('ghcr', (sources - ['-t']).map { |s| s.split('@').last })
      tags.each { |t| state.tag('ghcr', t.split(':').last, list) }
      state.save
    end
  end

  def jq(object, args)
    filter = args[args.index('--jq') + 1] if args.include?('--jq')
    out, status = Open3.capture2('jq', '-r', filter || '.', stdin_data: JSON.generate(object))
    print out
    exit status.exitstatus
  end

  def gh(state, args)
    case args
    in ['api', *rest]
      answer = state.data['api'][rest.find { |a| a.start_with?('repos/') }]
      puts "HTTP/2.0 #{answer ? '200 OK' : '404 Not Found'}" if rest.include?('-i')
      abort 'gh: Not Found (HTTP 404)' unless answer
      jq(answer, rest)
    in ['release', 'view', tag, *rest] then jq(state.data['api']["repos/#{REPO}/releases/tags/#{tag}"], rest)
    in ['release', 'download', tag, '-R', _, '-p', name, '-D', dir]
      assets = state.data['api'].dig("repos/#{REPO}/releases/tags/#{tag}", 'assets') || abort('release not found')
      assets.any? { |a| a['name'] == name } or abort 'no assets match the file pattern'
      File.write("#{dir}/#{name}", 'the asset')
    in ['attestation', 'verify', *] then puts 'verified'
    in ['run', 'list', *rest] then jq([{ status: 'completed', conclusion: 'success', url: 'https://run' }], rest)
    end
  end

  def curl(state, args)
    url = args.last
    options = args.each_cons(2).to_h
    code = '200'
    headers = ''
    body =
      case url
      when %r{\Ahttps://(auth\.docker\.io|ghcr\.io)/token\?} then { 'token' => 'token' }
      when %r{\Ahttps://(registry-1\.docker\.io|ghcr\.io)/v2/(library/nginx|#{REPO})/(manifests|blobs)/(.+)\z}
        registry = $1 == 'ghcr.io' ? 'ghcr' : 'hub'
        digest = state.digest(registry, $4)
        headers = "HTTP/2 200\r\ndocker-content-digest: #{digest}\r\n"
        digest ? state.data[registry][digest] : (code = '404') && {}
      else abort "curl: #{url}"
      end
    File.write(options['-o'], args.include?('-I') ? '' : JSON.generate(body))
    File.write(options['-D'], headers) if options['-D']
    print code
  end
end

if ARGV.first == '--fake'
  Fake.public_send(ARGV[1], State.new(ENV.fetch('FAKE_STATE')), ARGV.drop(2))
  exit
end

require 'minitest/autorun'

class ReleaseWorkflows < Minitest::Test
  ROOT = File.expand_path('../..', __dir__)
  IMAGES = YAML.load_file("#{ROOT}/.github/workflows/images.yml")
  TARBALL = YAML.load_file("#{ROOT}/.github/workflows/tarball.yml")
  MOVING = %w[mainline latest mainline-alpine alpine stable stable-alpine].freeze

  # A checkout with the tags of the test, and official images of two lines.
  def setup
    @dir = Dir.mktmpdir
    FileUtils.mkdir_p(["#{@dir}/bin", "#{@dir}/checkout/src/http", "#{@dir}/checkout/dist"])
    %w[docker gh curl].each do |name|
      File.write("#{@dir}/bin/#{name}", "#!/bin/sh\nexec '#{RbConfig.ruby}' '#{File.expand_path(__FILE__)}' --fake #{name} \"$@\"\n", perm: 0o755)
    end
    File.write("#{@dir}/checkout/dist/make_tarball.sh", 'echo made > "$3/made.tar.gz"')
    git('init', '-q')
    git('-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '--allow-empty', '-m', 'x')
    @tags = []
    state do |s|
      { 'mainline' => '1.31.11', 'stable' => '1.30.9' }.each do |line, version|
        { '' => 'debian', '-alpine' => 'alpine' }.each do |suffix, libc|
          image = s.image('hub', 'Env' => ["NGINX_VERSION=#{version}"], 'libc' => libc)
          index = s.index('hub', [image, image])
          s.tag('hub', "#{line}#{suffix}", index)
          s.tag('hub', "#{version}#{suffix}", index)
        end
      end
    end
  end

  def teardown
    FileUtils.rm_rf(@dir)
  end

  def git(*args)
    system('git', '-C', "#{@dir}/checkout", *args, exception: true)
  end

  def state
    s = State.new("#{@dir}/state.json")
    result = yield s
    s.save
    result
  end

  # A release with its tag, as GitHub has them after the publication.
  def release(tag, assets: ["ngx_mruby-#{tag.delete_prefix('v')}.tar.gz"], **fields)
    @tags << tag
    git('tag', tag)
    state do |s|
      s.data['api']["repos/#{REPO}/git/matching-refs/tags/v3."] = @tags.map { |t| { ref: "refs/tags/#{t}" } }
      s.data['api']["repos/#{REPO}/contents/.github/workflows/images.yml?ref=#{tag}"] = { sha: 'x' }
      s.data['api']["repos/#{REPO}/releases/tags/#{tag}"] = { assets: assets.map { |name| { name: name } }, **fields }
    end
  end

  # Runs the shell of a step for a tag: its output and status, with the
  # outputs that it wrote.
  def step(workflow, job, name, tag, context = {})
    context = { 'github.token' => 'token', 'github.actor' => 'actor', 'github.repository' => REPO,
                'github.event_name' => 'push', 'github.ref_type' => 'tag', 'github.ref_name' => tag,
                'github.sha' => 'commit', 'inputs.lines' => '', 'inputs.libcs' => '', 'inputs.publish' => '',
                'inputs.release' => tag, 'needs.plan.outputs.version' => tag.delete_prefix('v') }.merge(context)
    step = workflow['jobs'][job]['steps'].find { |s| s['name'] == name } or flunk "no step #{name}"
    env = (workflow['env'] || {}).merge(step['env'] || {}).transform_values do |value|
      value.to_s.gsub(/\$\{\{ *(.*?) *\}\}/) { context.fetch($1) }
    end
    output = "#{@dir}/output"
    FileUtils.rm_f(output)
    out, status = run_bash(env.merge('GITHUB_OUTPUT' => output), '-e', '-o', 'pipefail', '-c', step['run'])
    outputs = File.exist?(output) ? File.readlines(output, chomp: true).to_h { |l| l.split('=', 2) } : {}
    [out, status, outputs]
  end

  def run_bash(env, *args)
    env = { 'PATH' => "#{@dir}/bin:#{ENV.fetch('PATH')}", 'FAKE_STATE' => "#{@dir}/state.json" }.merge(env)
    Open3.capture2e(env, 'bash', *args, chdir: "#{@dir}/checkout")
  end

  # The run of images.yml for a tag up to its job manifest: the outputs of
  # plan, with the images built and pushed by their digests.
  def build(tag)
    version = tag.delete_prefix('v')
    File.write("#{@dir}/checkout/src/http/ngx_http_mruby_module.h", %(#define MODULE_VERSION "#{version[/[^-]+/]}"\n))
    out, status, plan = step(IMAGES, 'plan', 'Decide the version, the cells and whether to publish', tag)
    assert status.success?, out
    plan['digests'] = JSON.parse(plan['matrix'])['include'].map do |cell|
      digest = state do |s|
        s.image('ghcr', 'Labels' => { 'org.opencontainers.image.base.digest' => cell['base_digest'] }, 'image' => [tag, cell])
      end
      [cell['cell'], cell.values_at('tag', 'line', 'libc').push(digest).join(' ')]
    end
    plan
  end

  def manifest(tag, plan)
    images = "#{@dir}/checkout/images"
    FileUtils.rm_rf(images)
    plan['digests'].each do |cell, line|
      FileUtils.mkdir_p("#{images}/image-#{cell}")
      File.write("#{images}/image-#{cell}/#{cell}.digest", "#{line}\n")
    end
    step(IMAGES, 'manifest', 'Write the manifest lists and the tags', tag,
         plan.transform_keys { |k| "needs.plan.outputs.#{k}" })
  end

  # The tag <release>-nginx<version> of the image that each tag that moves
  # names.
  def moving_tags
    tags = state { |s| s.data['ghcr'].reject { |k, _| k.start_with?('sha256:') } }
    tags.slice(*MOVING).transform_values { |digest| tags.except(*MOVING).key(digest) }
  end

  def of_release(version)
    { 'mainline' => 'nginx1.31.11', 'latest' => 'nginx1.31.11', 'mainline-alpine' => 'nginx1.31.11-alpine',
      'alpine' => 'nginx1.31.11-alpine', 'stable' => 'nginx1.30.9', 'stable-alpine' => 'nginx1.30.9-alpine' }
      .transform_values { |nginx| "#{version}-#{nginx}" }
  end

  def publish(tag)
    release(tag)
    out, status = manifest(tag, build(tag))
    assert status.success?, out
  end

  # --- The tags that move ---

  def test_a_release_gets_the_tags_that_move_and_a_pre_release_does_not
    publish('v3.0.0-rc.5')
    assert_empty moving_tags
    publish('v3.0.0')
    assert_equal of_release('3.0.0'), moving_tags
    publish('v3.1.0-rc.1')
    assert_equal of_release('3.0.0'), moving_tags
    publish('v3.0.10')
    publish('v3.0.9')
    assert_equal of_release('3.0.10'), moving_tags
  end

  # A rebuild of 3.0.0, or its failed run that is run again, is planned
  # before 3.0.1 is published and writes its tags after 3.0.1 did.
  def test_a_run_of_an_older_release_does_not_move_the_tags_back
    release('v3.0.0')
    older = build('v3.0.0')
    publish('v3.0.1')
    out, status = manifest('v3.0.0', older)
    assert status.success?, out
    assert_equal of_release('3.0.1'), moving_tags
  end

  def test_no_tag_is_written_when_the_tags_of_the_repository_cannot_be_read
    release('v3.0.0')
    plan = build('v3.0.0')
    state { |s| s.data['api'].clear }
    out, status = manifest('v3.0.0', plan)
    refute status.success?, out
    assert_empty(state { |s| s.data['ghcr'].keys.grep_v(/\Asha256:/) })
  end

  # The read and the move of two tags do not interleave, and GitHub does not
  # cancel a job that waits for the group when another one arrives (its
  # default keeps one waiting job).
  def test_the_manifest_jobs_of_all_tags_share_one_concurrency_group
    group = IMAGES['jobs']['manifest']['concurrency'] or flunk 'no concurrency group'
    refute_match(/\$\{\{/, group.fetch('group'))
    assert_equal false, group['cancel-in-progress']
    assert_equal 'max', group['queue']
  end

  # --- The daily comparison ---

  def rebuilds
    out, status = run_bash({}, "#{ROOT}/.github/scripts/image_rebuilds.sh")
    assert status.success?, out
    out
  end

  def test_the_daily_comparison_finds_nothing_after_a_release
    publish('v3.0.0')
    assert_includes rebuilds, 'nothing to build'
    publish('v3.1.0-rc.1')
    assert_includes rebuilds, 'nothing to build'
  end

  def test_the_daily_comparison_rebuilds_when_a_tag_names_an_older_release
    publish('v3.0.0')
    older = state { |s| s.data['ghcr']['latest'] }
    publish('v3.0.1')
    state { |s| s.tag('ghcr', 'latest', older) }
    out = rebuilds
    assert_equal ["to start: gh workflow run images.yml --repo #{REPO} --ref v3.0.1 -f lines='mainline' -f libcs='debian' -f publish=true"],
                 out.lines(chomp: true).grep(/\Ato start/), out
  end

  def test_the_daily_comparison_rebuilds_when_a_tag_that_moves_is_missing
    publish('v3.0.0')
    state { |s| s.data['ghcr'].delete('stable-alpine') }
    assert_includes rebuilds, "--ref v3.0.0 -f lines='stable' -f libcs='alpine'"
  end

  # --- The source of the images ---

  def source(tag)
    FileUtils.rm_rf("#{@dir}/checkout/source")
    out, status = step(IMAGES, 'source', 'Get the source tarball', tag)
    [out, status, Dir.children("#{@dir}/checkout/source")]
  end

  def test_the_images_of_a_tag_are_built_from_the_asset_of_its_release
    release('v3.0.0')
    out, status, files = source('v3.0.0')
    assert status.success?, out
    assert_equal ['ngx_mruby-3.0.0.tar.gz'], files
  end

  def test_a_release_without_its_tarball_gets_no_images
    release('v3.0.0', assets: [])
    out, status, files = source('v3.0.0')
    refute status.success?, out
    assert_empty files
    out, status, files = source('v3.0.1')
    refute status.success?, "a tag without a release: #{out}"
    assert_empty files
  end

  # --- The draft release ---

  def test_the_tarball_is_attached_only_when_the_mark_of_a_pre_release_fits_the_tag
    { 'v3.0.0-rc.5' => true, 'v3.0.0' => false }.each do |tag, prerelease|
      release(tag, isDraft: true, targetCommitish: 'commit')
      [true, false].each do |mark|
        state { |s| s.data['api']["repos/#{REPO}/releases/tags/#{tag}"]['isPrerelease'] = mark }
        out, status = step(TARBALL, 'attach', 'Check the draft release', tag)
        assert_equal mark == prerelease, status.success?, "#{tag}, isPrerelease #{mark}: #{out}"
      end
    end
  end
end
