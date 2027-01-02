# Distribution: images on GHCR and a release source tarball

Status: the pull request to `next` of section 12 is implemented in
[#926](https://github.com/matsumotory/ngx_mruby/pull/926): the images, the
source tarball, their workflows and checks, and the dynamic cell of the
suite with NDK loaded as a module. The point of 2.4 that this document left
unverified was checked there first: on 2026-12-06, ngx_mruby with NDK
loaded as a dynamic module passed `nginx -t` and answered from
`mruby_content_handler_code` and `mruby_set_code` in the official images of
nginx 1.31.10 and 1.30.8, on Debian and Alpine. The daily rebuild of
section 12 is `.github/workflows/image-rebuilds.yml` on `master`, which
[docs/releases/README.md](../../releases/README.md) describes. This is the design of step 5 of section 6 of
[the plan](../v3-plan.md), distribution (Pillar D). Its seven decisions were
adopted on 2026-12-03 (decisions 1 to 3) and 2026-12-04 (decisions 4 to 7);
section 11 records them. Facts cite a file of this repository or a source of
section 14, read on 2026-12-03.

## 1. What users get

Today a user of 3.x builds nginx and ngx_mruby together from source
([docs/install](../../install/README.md)): Ruby with rake, bison, a C compiler
and the development headers of OpenSSL, PCRE and zlib, a build that clones
the third-party mrbgems from GitHub, and a few minutes of compilation. A
dynamic module only loads into the nginx binary that was built with it, so
the guide says not to copy it into another nginx. The releases on GitHub
have no assets, and the Docker image of the separate `docker-ngx_mruby`
repository is historical (`docs/install/README.md`, "Playing with an
example Docker image").

With these decisions, a 3.x release (from the first pre-release after the
implementing pull requests are merged, decision 4 of section 11) gives
users three more ways:

1. **Run it.** `docker run ghcr.io/matsumotory/ngx_mruby:3.0.0-nginx1.31.10`
   starts the official nginx image of that version with ngx_mruby loaded.
   No compiler, no Ruby and no GitHub clone on the user's side. The same tag
   with `-alpine` is built on the official Alpine image.
2. **Add it to an image of their own.** A Dockerfile `FROM nginx:1.31.10`
   copies the two modules out of the image of the same nginx version
   (`COPY --from=ghcr.io/matsumotory/ngx_mruby:3.0.0-nginx1.31.10
   /usr/lib/nginx/modules/ /usr/lib/nginx/modules/`) and adds two
   `load_module` lines. The image is how the `.so` of each nginx version is
   delivered (section 4).
3. **Check where it came from.** `gh attestation verify
   oci://ghcr.io/matsumotory/ngx_mruby:<tag> -R matsumotory/ngx_mruby`
   shows that the image was built by this repository's workflow from the
   commit of the tag, and the SBOM attached to it lists what is inside.

Building from source stays documented as today, and stays the way to run
ngx_mruby with an nginx that is not the official image (a distribution's
nginx, a custom build). The release also carries a source tarball with the
third-party mrbgems and hiredis inside (decision 6), so that such a build
does not need GitHub at build time.

## 2. Facts that the design rests on

### 2.1 nginx versions and dynamic modules

- A dynamic module loads only into an nginx of the same version, to the
  patch level, and with the same module signature
  (`src/core/ngx_module.c`; 3.1 of the plan). `--with-compat` makes the
  signature independent of most configure options, and the official nginx
  packages are configured with it, with the stream module and with
  `--modules-path=/usr/lib/nginx/modules` (`BASE_CONFIGURE_ARGS` in
  `debian/Makefile` and `alpine/Makefile` of nginx/pkg-oss).
- nginx loads a module with `dlopen(path, RTLD_NOW | RTLD_GLOBAL)`
  (`src/os/unix/ngx_dlopen.h`), so a module loaded earlier provides its
  symbols to the modules loaded after it. `docker-nginx/modules` relies on
  this when it builds lua-nginx-module with the separate `ndk` module of
  pkg-oss (`ENABLED_MODULES="ndk lua"`).
- nginx releases often, and most releases in 2026 carry security fixes. From
  1.30.0 (2026-04-14) to 2026-11-23, stable had eight patch releases
  (1.30.1 to 1.30.8), and mainline eleven releases from 1.31.0 (2026-05-13)
  to 1.31.10 (2026-11-23): nineteen nginx versions in six and a half months,
  about three a month (nginx.org CHANGES and CHANGES-1.30). Each of them
  needs its own build of a dynamic module. On 2026-12-03 the current
  versions are 1.31.10 (mainline) and 1.30.8 (stable); `nginx_version` of
  this repository says 1.31.8.

### 2.2 How nginx modules reach users

| Who | What they publish | Who builds the module for each nginx version |
|---|---|---|
| nginx.org packages (njs, acme, otel, ...) | one `nginx-module-*` package per nginx version, for example `nginx-module-njs=1.31.10+1.0.2` | nginx, with each nginx release |
| Official Docker image (`nginx/docker-nginx`) | images per nginx version on Debian `trixie-slim` and Alpine 3.24; nginx.org packages on amd64 and arm64, a build from pkg-oss on other architectures | nginx |
| `docker-nginx/modules` | a Dockerfile that builds modules with `ENABLED_MODULES="ndk lua"`; a module is a pkg-oss name or a directory with `source`, `build-deps` and `prebuild`, built by `build_module.sh -v $NGINX_VERSION -f -y` | the user, against the image they choose |
| pkg-oss `build_module.sh` | deb, rpm or apk of a third-party module, for a given nginx version | the user; the script stops when the module's tree has no `config` file ("Cannot locate module config file"), and with `-f` converts a `config` that lacks `. auto/module` |
| Alpine aports | `nginx-mod-*` subpackages built in the nginx APKBUILD with `--add-dynamic-module` from each module's tarball (`_add_module`); NDK is `devel-kit` v0.3.5; ngx_mruby is not there | the distribution, with each nginx package |
| OpenResty | its own nginx bundle with packages for many distributions and architectures | OpenResty, as its own nginx |
| nginx-acme, nginx-auth-jwt | a source tarball on the GitHub release (nginx-acme with a `.asc`, nginx-auth-jwt a `-full` tarball with its dependencies); no binaries | the user or a packager |

No project in this list that is not the vendor of the nginx it runs on
publishes a `.so` per nginx version on its releases. Binaries come from
whoever builds the nginx: nginx, a distribution, or OpenResty for its own
bundle. Projects of the size of ngx_mruby publish source, and the user
builds.

### 2.3 GitHub

- Artifact attestations: `actions/attest@v4` makes a provenance attestation
  of a file or of an image digest (with `push-to-registry: true` for GHCR),
  and of an SBOM (`sbom-path`, SPDX or CycloneDX; the documentation points
  to `anchore/sbom-action` to make one). Public repositories sign through
  the Sigstore public-good instance, with an entry in its public
  transparency log. Attestations alone give SLSA v1.0 Build Level 2;
  reusable workflows can reach Level 3. Users check with `gh attestation
  verify`. The jobs need `id-token: write` and `attestations: write`, and
  `packages: write` for an image.
- Immutable Releases (generally available since 2025-10-28): once a release
  is published, its assets and its tag are locked; title and notes stay
  editable. Assets cannot be added after publishing (uploads are refused
  with HTTP 422), so they are attached to a draft first. A tag name used by
  an immutable release cannot be used again, even after the tag is deleted.
  Publishing makes a release attestation of the tag, the commit and the
  assets. The setting applies only to releases published after it is turned
  on. On 2026-12-03 it is off for this repository (`gh api
  repos/matsumotory/ngx_mruby/immutable-releases` gives `"enabled": false`),
  and no release has an asset.
- GHCR visibility: a package first published under a personal account is
  private, and a package linked to a repository inherits its access
  permissions but not its visibility. Until someone changes it under
  "Package settings", "Danger Zone", "Change visibility", nobody else can
  pull it. "Once you make a package public, you cannot make it private
  again." A version of a public package can be deleted only while it has
  no more than 5,000 downloads, and the whole package only while no
  version has more; after that, only GitHub Support can help. A deleted
  package or version can be restored within 30 days.
- Triggers: "Scheduled workflows will only run on the default branch", and
  the default branch of this repository is `master` (`gh api
  repos/matsumotory/ngx_mruby --jq .default_branch`). That is why
  `nginx-tests-nightly.yml` and `valgrind-nightly.yml` live on `master` and
  start a workflow on `next` with `gh workflow run ... --ref next` (the
  header of `nginx-tests-nightly.yml` on `master`). `workflow_dispatch`
  runs a workflow on a branch or a tag, not on a commit, and a dispatch
  made with `GITHUB_TOKEN` starts a run, which other events made with that
  token do not. A dispatch "will only trigger a workflow run if the
  workflow file exists on the default branch", and "Once a workflow has
  run at least once, you can dispatch it against any branch or tag". So a
  workflow that exists only on `next` can be dispatched only after another
  trigger has run it once: `nginx-tests.yml` is not on `master`, and its
  nightly dispatch on `next` works because its first runs were
  `pull_request` runs (the earliest, run 42604459453, on 2026-11-09).
- Permissions: a job's `permissions` set the access of the `GITHUB_TOKEN`
  of that job. "The `GITHUB_TOKEN` has read-only permissions in pull
  requests from forked repositories"; for a pull request from a branch of
  the same repository, the write permissions that a job declares stay.
- The permission `artifact-metadata: write`, with `push-to-registry: true`,
  lets the action create storage records on an organization's linked
  artifacts page. This repository belongs to a personal account, so the
  workflows do not take it.
- Cost: standard GitHub-hosted runners are free for public repositories,
  and the public-repository runners include `ubuntu-24.04-arm` (4 CPUs,
  16 GB). GHCR storage and transfer are free for public packages, with a
  notice of at least one month before that changes; the package is public
  only after the change of visibility above. Larger runners are
  billed, also for public repositories, and this proposal does not use
  them.

### 2.4 What a dynamic module of ngx_mruby needs

- **NDK.** ngx_mruby includes `ndk.h` (`src/http/ngx_http_mruby_module.h`)
  and calls `ndk_set_var_multi_value_core` for `mruby_set`
  (`src/http/ngx_http_mruby_module.c`). Today's dynamic build adds NDK to
  nginx as a static module (`--add-module=$(NDK_ROOT)` in `Makefile.in`;
  `docs/install/README.md`, "Building ngx_mruby as a dynamic module"). The
  official nginx has no NDK, so an image must also load NDK as a dynamic
  module, `ndk_http_module.so`, before ngx_mruby. NDK's `config` supports a
  dynamic build (`ngx_module_name="ndk_http_module"`), and the vendored
  NDK (`dependence/ngx_devel_kit`) is v0.3.4, as in pkg-oss (which adds a
  patch for the script codes of nginx 1.31.3). Unverified: that
  `ngx_http_mruby_module.so` loads and passes the suite with NDK loaded as a
  module instead of linked into nginx. No CI cell runs that arrangement yet.
- **A configured tree.** nginx's build reads ngx_mruby's `config`. A
  checkout has none: `./configure` generates it from `config.in`
  (`AC_CONFIG_FILES([Makefile config])` in `configure.in`), and
  `.gitignore` lists it. Its dynamic part does use `auto/module`, but it
  reads `mrbgems_config_dynamic` and links `libmruby.a`, which exist only
  after the mruby build with rake (`config.in`, `Makefile.in`). So
  `--add-dynamic-module=<a checkout>` alone, which is what
  `build_module.sh`, `docker-nginx/modules` and aports do, does not build
  ngx_mruby; the build runs `./configure` and the mruby build first, as
  `build.sh` does.
- **What the build downloads.** The build clones the third-party mrbgems
  from GitHub at the commits of `build_config.rb.lock` (`commit:` lines;
  `docs/install/README.md`, "Gem commits"). mruby-redis's build also
  clones hiredis by its tag, outside the lock (`git clone --depth 1
  --branch v1.5.0 https://github.com/redis/hiredis.git` in the job
  `build (1.30.6, TRUE)` of run
  [47083368245](https://github.com/matsumotory/ngx_mruby/actions/runs/47083368245)).
  Nothing else is downloaded during that build (the bundled onigmo of
  mruby-onig-regexp comes with the gem). Debian Policy forbids network
  access during a package build (3.7 of the plan).
- **Shared libraries.** The `.so` of the dynamic cell of CI links
  `libmruby.a` and the hiredis of mruby-redis statically, and `libcrypto`,
  `libm`, `libpthread` and `librt` from the system (the link line of
  `ngx_http_mruby_module.so` in the job `build (1.30.6, TRUE)` of run
  [47083368245](https://github.com/matsumotory/ngx_mruby/actions/runs/47083368245),
  2026-12-03). The official images have OpenSSL 3.5 (Debian trixie
  3.5.9, Alpine 3.24 3.5.10), the baseline of decision 3 of the plan, and
  the official nginx links it, so the module needs nothing that the image
  lacks.

## 3. What this changes in the plan's candidates

The four Pillar D rows of the plan (section 4) are kept or changed as
follows; the table splits the row of the images in two, since its
`docker-nginx/modules` part is not taken up now. The plan's rows are
updated by the pull request that implements this proposal.

| Candidate in the plan | Here | Why |
|---|---|---|
| Dynamic module as the default artifact, one `.so` per nginx version, stable and mainline, x86_64 and aarch64, Debian and Alpine; static build documented | Kept, but the `.so` reaches users inside the images, not as release assets | Nineteen nginx versions in six and a half months (2.1). With Immutable Releases, a release cannot get the `.so` of an nginx version that came out after it (2.3); without them, the assets of a release would keep changing. No comparable project attaches such builds to its releases (2.2) |
| OCI images on GHCR based on the official images, with provenance and SBOM | Kept, as the main artifact | It is the deployment target of 3.2 of the plan, and it pins the nginx version and the libc together with the module |
| `docker-nginx/modules` definition for `ENABLED_MODULES` | Not now | Needs a `config` that builds mruby by itself (2.4) and the NDK pairing with pkg-oss's `ndk`, which is unverified. Taken up when a user asks, after the images (section 13) |
| Releases with a source tarball (gems vendored), `.so` artifacts, attestations and SBOM; Immutable Releases; never rename a tag | Kept without the `.so` assets; the tarball and its attestation are attached to a draft, then the release is published | Immutable Releases need every asset before publishing (2.3) |
| deb/rpm through pkg-oss `build_module.sh`; Alpine `_add_module` | Not now | Both build a module from `--add-dynamic-module` alone, which ngx_mruby's build does not support (2.4), and no packager has asked (2.5 of the plan) |

## 4. What is built

| Artifact | Where | For which versions |
|---|---|---|
| Image on the official nginx image (Debian) | `ghcr.io/matsumotory/ngx_mruby:<version>-nginx<nginx>` | `linux/amd64` and `linux/arm64` in one manifest list |
| Image on the official Alpine image (musl) | `...:<version>-nginx<nginx>-alpine` | the same |
| Source tarball with the third-party mrbgems and hiredis inside, each with its license file | asset of the GitHub release, `ngx_mruby-<version>.tar.gz` | each 3.x release and pre-release that has images |
| Provenance of each image and of the tarball, SBOM of each image | GitHub's attestation store, and pushed to GHCR beside the image | every artifact above |

- `<version>` is the ngx_mruby version without the `v`, `3.0.0` or
  `3.0.0-beta.1`. `<nginx>` is the nginx version of the base image.
- nginx versions: the newest patch of the stable line and of the mainline
  line that 3.x supports (decision 2 of the plan: 1.30 and 1.31 now). When
  nginx releases a new patch, the images of that line are built for it
  (section 5). The images of older patches stay, and are not rebuilt.
- ngx_mruby versions: images are built for the newest release of 3.x, and
  before 3.0.0 for the newest pre-release. An older release keeps the
  images it has. Only the latest release is supported
  ([SECURITY.md](../../../SECURITY.md#supported-versions)).
- Architectures: amd64 and arm64, the two on which the official image
  installs nginx.org packages, and the two that GitHub runs natively on
  free runners. The official image's other architectures (built from
  pkg-oss) are left out.
- Tags that move, from 3.0.0 on: `mainline` and `latest` (the newest
  mainline image), `stable`, and the same with `-alpine`, as the official
  image names them. Pre-releases get only the fixed tags.
- Contents: the base image, `ndk_http_module.so` and
  `ngx_http_mruby_module.so` in `/usr/lib/nginx/modules/`, and two
  `load_module` lines at the top of `/etc/nginx/nginx.conf`. Labels: the
  OCI labels for the source, the revision and the version, and
  `org.opencontainers.image.base.digest` with the digest of the base
  image.
- The static build stays documented and is not released as a binary
  (decision 4 of the plan).

## 5. How it is built

### 5.1 The build of one image

One Dockerfile in the repository, with two stages, for both libcs (the
package manager is chosen by the base):

1. Builder, `FROM` the official image of the cell (`nginx:1.31.10` or
   `nginx:1.31.10-alpine`): installs the build requirements of
   `docs/install/README.md`; fetches the nginx source of the image's
   `NGINX_VERSION` from nginx.org and checks its signature; runs
   ngx_mruby's `./configure` and the mruby build from the release's source
   tarball when the release has one (decision 6), after checking its
   attestation, so that the image and the tarball have the same inputs and
   the build fetches no gem and no hiredis, or else from the checkout of
   the tag, with the gems at the commits of the lock and hiredis at its
   tag; configures nginx with the arguments that `nginx -V` of the image
   prints (so `--with-compat` and the same options as the official
   binary), plus `--add-dynamic-module` for NDK and for ngx_mruby; and runs
   `make modules`. This is what `build_module.sh` does with a package's
   arguments, without its packaging.
2. Final, `FROM` the same image: copies the two `.so` files and adds the
   `load_module` lines.

The release builds of the repository (`test/build_release.sh`) compile
ngx_mruby with `-O2 -g` and mruby with the `-O3 -g` of its gcc toolchain,
without `MRB_GC_STRESS` and without `--with-debug`; the images use the same
flags for ngx_mruby and mruby, and the flags of the official binary
(`--with-cc-opt` of `nginx -V`) for nginx's part.

### 5.2 Workflows and when they run

| Workflow | Branch | Runs on | Does |
|---|---|---|---|
| Source tarball | `next` (the base branch of 3.x releases; `master` after v3 is promoted) | `workflow_dispatch` with the input `release`, which the session starts after it created the draft release; `pull_request` to `next` that changes the files of the build (below) | on a dispatch, stops unless the commit it runs on (`github.sha`) is the draft's target commit; makes the tarball from that commit with the gems at the commits of `build_config.rb.lock` and hiredis at its tag, each with its license file and a manifest of what is bundled (repository, commit, license); builds it once without network in a container; attests it; uploads it to the draft. On a pull request, or on a dispatch without `release`, it makes and builds the tarball from the commit it runs on and stops there: no attestation, no upload |
| Images | `next`, and so in every 3.x tag | the push of a `v3.*` tag; `workflow_dispatch` on a tag (the rebuilds below), with inputs for the cells to build and for building without pushing; `pull_request` to `next` that changes the files of the build (below), which builds and checks without pushing | builds the cells (2 nginx versions × 2 libcs × 2 architectures), runs the check of section 6 on each, pushes each image by digest, attests provenance and SBOM, then writes the manifest lists and the tags |
| Image rebuilds | `master` | a daily `schedule` | compares the digests of `nginx:mainline`, `nginx:stable` and their `-alpine` images with the label `org.opencontainers.image.base.digest` of the newest images of ngx_mruby, and for the cells whose base changed (a new nginx patch, or a rebuild of the official image for its base) runs `gh workflow run <images workflow> --ref <the newest 3.x tag>` with those cells; builds nothing when nothing changed (decision 3) |

The provenance names the commit that a run checked out and the ref it ran
on. Run from the tag, the images workflow names the tag and its commit,
for the first images and for the rebuilds alike, as section 1 says. The
cost is that a rebuild uses the images workflow and the Dockerfile as they
are at that tag: a fix to them reaches the images of the next release, not
the rebuilds of the current one. Dispatching the rebuilds on `next`
instead would take the fixes at once, but the provenance would then name
the head of `next`, not the release.

The tarball workflow runs while the release is a draft, so no tag exists
yet, and `workflow_dispatch` takes a branch or a tag, not a commit. The
session therefore starts it on the base branch while the head of that
branch is the draft's target commit, which it is right after the check of
"Before the tag": the release is published at the commit where the check
ends ([docs/releases/README.md](../../releases/README.md)). The attestation
then names `refs/heads/next` and the target commit, and step 3 of section
8 checks both. When another pull request was merged in between, the
workflow stops, and the check of "Before the tag" decides the commit again.

The rebuild workflow is on `master` because GitHub runs a `schedule` only
from the default branch (2.3), as `nginx-tests-nightly.yml` and
`valgrind-nightly.yml` are. Its job needs only `actions: write`. It is added
by a pull request to `master` of its own (section 12); after v3 is promoted
to `master`, it is the same file on the same branch.

The tarball's manifest is also copied into the images
(`/usr/share/doc/ngx_mruby/`). The SBOM of an image is made from the image;
the implementing pull request checks whether it lists what is linked
statically (`libmruby.a`, the gems, hiredis), and when it does not, adds
the entries of the manifest to it.

Rules for the workflows: actions pinned by SHA, and checked by zizmor like
the other workflows; `contents: read` at the top and the write permissions
only on the jobs that publish (`packages: write`, `id-token: write`,
`attestations: write`; `contents: write` only for the upload to the draft;
not `artifact-metadata: write`, see 2.3);
`GITHUB_TOKEN` only, no other secret; no `pull_request_target`.

How each workflow gets its first run. Both workflows on `next` exist only
there, so a dispatch reaches them only after another trigger ran them once
(2.3). Each therefore also runs on `pull_request` to `next`, only when the
pull request changes the files of the build: the Dockerfile, the check
script, the tarball script and the two workflow files. A draft skips the
jobs, as the other workflows do, so the run that counts starts when the
pull request is marked ready. These runs build and check without
publishing, and the workflows make sure of it by their jobs, not by the
event: each job's `permissions` set what the `GITHUB_TOKEN` of that job
can do, and only a pull request from a fork turns write permissions into
read-only ones, so the run of a pull request from a branch of this
repository gets every write permission that its jobs declare. So the
build and the check of section 6 are jobs with `contents: read` only, and
the push to GHCR, the attestations and the upload to the draft are
separate jobs with the write permissions they need (`packages: write`,
`id-token: write`, `attestations: write`, `contents: write`), which do
not run on `pull_request` (`if: github.event_name != 'pull_request'`)
and take the built images or tarball from the build jobs. One job never
does both. The
implementing pull request to `next` makes the first run of both, which is
why a dispatch of the tarball workflow at the first release and the
rebuilds from `master` are accepted; the images workflow also runs on the
push of each tag before any rebuild. The same runs build the cells that
the author's machine does not have, which "Branches and pull requests" in
AGENTS.md keeps for CI, and they cost the minutes of section 9 only for
pull requests that change those files. The rebuild workflow is on
`master`, the default branch, and needs no such run. The other way,
files of the same names on `master` so that the dispatch finds them, was
not chosen: `master` would carry two workflow files of 3.x that do
nothing there, which a reader of 2.x would have to tell apart from the
working ones.

## 6. Checks

Each cell checks its image before it is pushed: `nginx -t` with the
`load_module` lines; nginx started in the container, with a location whose
`mruby_content_handler_code` answers `Nginx.module_version`, and one whose
`mruby_set_code` sets a variable that `return 200` prints; the version that
answers equals the tag's; `ldd` of `ngx_http_mruby_module.so` names only
libraries that the base image has. A cell that fails pushes nothing, and
no tag moves.

These checks show that the published module loads and answers in its
image; they do not test ngx_mruby. The suite tests ngx_mruby, as today, in
the cells of `test.yml` and locally. So that the suite covers the
arrangement the images ship, the dynamic cell of the suite loads NDK as a
dynamic module too (a change of `test.sh` in the implementing pull
request, among the details of section 11 that are not decided;
`build.sh`, which users run, keeps NDK static unless that
pull request writes a release note for the change).

How this follows "CI is limited to what cannot run locally" (AGENTS.md,
"Branches and pull requests"): the images are a deploy, like the deploy of
`site.yml`, and not a repetition of local tests. An image built on a
machine and pushed by hand would carry no attestation, so the published
build has to run on GitHub's runner; the one check per cell is what makes
a broken build fail before it is published. Locally, the author of a change
to the Dockerfile or the workflows builds the cells that the machine runs
(on Apple silicon, the arm64 images of both libcs natively; amd64 in a
container under emulation), runs the same check script, and runs zizmor,
before the pull request is marked ready; the `pull_request` run of 5.2
then builds every cell on the runners.

## 7. Provenance, SBOM and Immutable Releases

- Every image digest gets a provenance attestation and an SBOM (SPDX JSON,
  made from the image), both pushed to GHCR beside the image. The tarball
  gets a provenance attestation. `gh attestation verify` checks them, and
  the release body and the install guide show the command. For an image,
  `--source-ref refs/tags/<tag>` makes the check also require the tag; for
  the tarball, `--source-ref refs/heads/next --source-digest <the target
  commit>` and `--signer-workflow` with the tarball workflow's path require
  the commit of the release (5.2).
- No GPG signature: the attestation identifies the workflow, the commit and
  the repository, and is checked with `gh` without a key to distribute.
- Immutable Releases (decision 2): turned on before the first release that
  carries the tarball. A published release then keeps its tarball and its
  tag, publishing adds the release attestation, and a tag name of such a
  release cannot be used again, which enforces "never rename a tag" (#527).
  The images are not release assets, so new nginx versions do not need a
  change of a published release. Turning it on affects 2.x releases of
  `master` too: they have no assets, and their bodies stay editable, so the
  step that adds an advisory id to a published body
  ([docs/releases/README.md](../../releases/README.md), "Security fixes")
  keeps working.

## 8. The release procedure

The implementing pull request changes "Before the tag" and "The GitHub
release" of [docs/releases/README.md](../../releases/README.md) for 3.x
releases. The owner's go-ahead for a release covers its tarball and its
first images, since publishing the release pushes the tag that starts the
images workflow. The rebuilds of decision 3 publish images later without a
go-ahead: they push new digests for the release that the owner already
let out, with the same module and a newer base. After the go-ahead, the
session:

1. creates the release as a draft at the commit where the check ends
   (`gh release create <tag> --draft --target <commit> ...`; a draft creates
   no tag yet);
2. starts the source tarball workflow on the base branch while the head of
   that branch is the draft's target commit (5.2), and waits for it;
3. downloads the asset and checks it: `gh attestation verify` with the
   source ref, the target commit and the workflow of 7; and the file list
   against `git archive <target commit>` plus the bundled sources that its
   manifest names;
4. publishes the draft (`gh release edit <tag> --draft=false`), which
   creates the tag and starts `test.yml` on the tag, as today, and the
   images workflow;
5. waits for the images workflow, and checks one image per libc with
   `gh attestation verify` and the check script of section 6;
6. the first time only: asks the owner to make the package public
   (decision 7), with the link to the package's settings, once step 5
   passed; until then nobody else can pull the images, so the release body
   names them only after that;
7. adds the image tags and the command of 7 to the release body (its notes
   stay editable under Immutable Releases);
8. starts `site.yml` as today.

For a release with a security fix, steps 2 to 4 come right after the
owner merged the fix from the private fork, so the time between the public
fix and the release grows by the run of the tarball workflow (about five
minutes, section 9). The images follow the tag as for other releases.

## 9. CI time and cost

Measured: in run
[47083368245](https://github.com/matsumotory/ngx_mruby/actions/runs/47083368245)
(2026-12-03, #917), the whole job of the dynamic cell `build (1.30.6, TRUE)`
took 6 minutes 23 seconds (10:10:41 to 10:17:04 UTC). Its log gives the
parts: OpenSSL from source 70 seconds (10:11:02 to 10:12:12); mruby with
the gems, the clones of the gems and of hiredis included, 1 minute 47
seconds (10:12:13 to 10:14:00); nginx's configure and compile and the link
of `ngx_http_mruby_module.so` 9 seconds (10:14:00 to 10:14:09, with the
flags of `test.sh`); then `test.sh`'s second mruby build, for the test
tools, 39 seconds (10:14:09 to 10:14:48), and the suite about 2 minutes 13
seconds (10:14:49 to 10:17:02). An image cell needs the first three parts
without OpenSSL (the image has it) and none of the last two: about 2
minutes of build. Estimated, not measured: with the pull of the base image,
the packages and the check of section 6, about 4 minutes per image cell;
the tables below count 5. The tarball workflow (the clones, one build
without network, the upload) also counts about 5 minutes. The implementing
pull request measures them.

| Event | Cells | Runner minutes (estimate) | Time until the images exist |
|---|---|---|---|
| A 3.x tag | 8 image cells + 1 tarball job | about 45 | about 10 minutes after the tag; the tarball before it |
| A new nginx patch of one line | 4 | about 20 | the next daily run, plus about 10 minutes |
| A rebuild of an official base image | the cells of that base | up to about 40 | the same |
| A day without changes | 1 job of the rebuild workflow on `master` that compares digests | about 1 | — |
| A ready pull request that changes the files of the build | 8 image cells and 1 tarball build, nothing pushed | about 45 | — |

With about three nginx versions a month (2.1), the nginx patches alone come
to about 60 runner minutes a month; the rebuilds of the official base images
add to it, and their frequency is not measured. All of it runs on standard
runners of a public repository and is free, and GHCR is free once the
package is public (2.3, decision 7). No job is added to `test.yml` or to
`ci-ok`, so pull requests take as long as today.

## 10. 2.x

Decided on 2026-12-04 (decision 5): no images and no tarball for 2.x. The
2.x line puts compatibility first and takes stability and security fixes
(AGENTS.md, "Branches and pull requests"); a new way to install is a new
feature, which goes to `next`. `master` commits no gem lock, so a 2.x
build takes the heads of the gems' branches, and its provenance would not
name the gem commits. 2.x support ends twelve months after 3.0.0 (decision
11 of the plan). Users of 2.x keep building from source.

## 11. Decisions

Decided earlier, and followed here: the dynamic module as the default
artifact and no binary of the static build (decision 4 of the plan); nginx
1.30 and 1.31 (decision 2 of the plan); OpenSSL 3.5 as the baseline
(decision 3 of the plan); the release procedure with the owner's go-ahead
for each release, and tags only through `gh release create` (AGENTS.md,
"Branches and pull requests").

Adopted on 2026-12-03 and 2026-12-04, as this document recommended. Each
item gives the decision, its reason, its cost and whether it can be undone.

1. **2026-12-03: the `.so` of each nginx version is delivered in the
   images on GHCR, not as release assets.** Reason: nineteen nginx
   versions in six and a half months (2.1), and under Immutable Releases a
   release cannot take an asset after it is published (2.3). Cost: users
   who want only the file copy it out of the image. Can be undone: release
   assets can be added to releases that are not published yet.
2. **2026-12-03: Immutable Releases are turned on for the repository
   before the first 3.x release that carries the tarball.** Reason: it
   locks the tarball and the tag that the attestations name, and enforces
   "never rename a tag" (#527). Cost: none in money; an asset that was
   forgotten needs a new version. Can be undone for later releases only:
   releases published while it is on stay immutable, and their tag names
   cannot be used again. A setting of the repository, which the owner
   changes.
3. **2026-12-03: when the digest of an official base image changes, the
   images of the newest 3.x tag are rebuilt and published without the
   owner's go-ahead.** A daily workflow on `master` compares the digests
   (a new nginx patch, or a rebuild of the base for its packages) and runs
   the images workflow on the newest 3.x tag (5.2). A fixed tag is then
   pushed again with the new digest and its own attestation, as the
   official image does with its tags; users who need a fixed image pin the
   digest. Releases and tags are still published after the owner's
   go-ahead (section 8). Reason: the images get nginx's security releases
   and the base's package updates within a day, and the module in them is
   the one of the release that the owner let out. Not chosen: building
   only on the tag and when the owner asks, which publishes nothing
   unasked but leaves nginx and the base as they were on the day of the
   tag. Cost: about 20 runner minutes per nginx patch, up to about 40 per
   base rebuild, free; a pull request to `master` for the rebuild
   workflow. Can be undone: the schedule is removed or turned off; images
   already pushed stay.
4. **2026-12-04: images are built and published from the first 3.x
   pre-release after the implementing pull requests are merged, with fixed
   tags only; the tags that move (`mainline`, `stable`, `latest` and their
   `-alpine` forms) start with 3.0.0.** Whether to build images at all was
   weighed against the work of keeping them up (the workflows, the daily
   rebuilds, the checks of each release). Reason: most problems that users
   report are build failures (2.5 of the plan), and images remove the
   build for users of the official nginx image; the Getting Started of the
   site (Pillar F, `site.md`) can then run v3 without compiling, and
   pre-release users report problems before 3.0.0. Not chosen: publishing
   no image and documenting a Dockerfile that users build themselves,
   which costs less to keep up but leaves every user with the build. Cost:
   about 45 runner minutes per pre-release, free. Can be undone in part:
   the publishing stops with a change of the workflow, but a version of a
   public package can be deleted only while it has no more than 5,000
   downloads, and is restored within 30 days at most (2.3).
5. **2026-12-04: no images and no tarball for 2.x** (section 10). Reason:
   a new way to install is a feature, which the 2.x policy sends to
   `next`, and 2.x has no gem lock for the provenance to name. Cost: none.
   Can be undone: the workflows could later take `v2.*` tags.
6. **2026-12-04: each 3.x release carries a source tarball with the
   third-party mrbgems and hiredis inside.** Reason: it is the input that
   the provenance names and that the images are built from (5.1); it
   builds without network, which a package build needs (Debian Policy); it
   keeps the sources of a release when a gem's repository or commit goes
   away; and it holds the hiredis that the build otherwise clones by its
   tag, outside the lock (2.4). The lock already pins every gem by commit,
   so a moved tag of a gem does not change a build today. Cost: about 5
   runner minutes per release, and three steps before publishing (section
   8). Can be undone: later releases can leave it out; releases published
   with it keep it.
7. **2026-12-04: the GHCR package is made public once, after the first
   push and right before the first images are announced** (after they
   passed the check of section 6; step 6 of section 8). Reason: a package
   first published under a personal account is private and does not take
   the visibility of the repository, so otherwise nobody else can pull the
   images, and GHCR is free only for public packages (2.3). Cost: none in
   money. Cannot be undone: "Once you make a package public, you cannot
   make it private again", and a version with more than 5,000 downloads
   cannot be deleted. A setting of the package ("Package settings",
   "Danger Zone", "Change visibility"), which the owner changes.

Not decided, and settled by the implementing pull requests within these
decisions: the names and the layout of the files (the Dockerfile, the
scripts, the workflows), the details of the build of section 5.1 and of
the check of section 6, the change of `test.sh` that loads NDK as a
dynamic module in the suite, how the SBOM covers what is linked
statically (5.2), and the wording of the release steps of section 8 in
`docs/releases/README.md`. If the unverified point of 2.4 fails, the
owner decides among the alternatives of section 12.

## 12. The pull requests that implement it

Two pull requests carry out the decisions, since a workflow with a
`schedule` has to be on `master` (2.3):

- **To `next`: the images and the tarball.** The Dockerfile, the check
  script, the images workflow and the tarball workflow, the change of
  `test.sh` that loads NDK as a dynamic module in the dynamic cell, a
  category for the new files in `test/ci/changes.sh` (an unknown top-level
  directory counts as `code` today and starts the build matrix) with its
  test, "Installing the image" in `docs/install/README.md`, the release
  steps in `docs/releases/README.md`, a section in `docs/test/README.md`,
  the entry under "Build and test changes" of `docs/releases/v3.0.0.md` and
  `.ja.md`, the Pillar D rows and step 5 of the plan, `docs/HANDOFF.md`,
  and this file moved to `docs/proposals/archive/`. It first checks the
  unverified point of 2.4 (ngx_mruby with NDK as a module, in both official
  images); if that fails, it stops and the owner gets the alternatives (NDK
  linked into the module, or the `mruby_set` path without NDK). Its run
  when it is marked ready is the first run of the tarball workflow and of
  the images workflow (5.2), so that a dispatch reaches them later; the
  review of that pull request checks that its build jobs are read-only and
  that its publishing jobs do not run on `pull_request`. Before
  the first release, the session dispatches the tarball workflow once on
  `next` without `release`, to see that the dispatch is accepted before a
  draft waits for it.
- **To `master`: the rebuild workflow** of 5.2 (decision 3), with its
  part of the release procedure in `docs/releases/README.md` of `master`.
  It dispatches only to a 3.x tag that has the images workflow, so it does
  nothing before the first release after the pull request to `next`, and it
  runs nothing of 2.x.

The images are pushed for the first time by the first release after both
are merged (decision 4). Turning on Immutable Releases (decision 2) and
making the package public (decision 7) are the owner's steps: the first
before that release, the second after its first images passed their check.

## 13. Not chosen

- **`.so` files per nginx version on the GitHub release.** See decision 1.
- **deb and rpm with `build_module.sh`, Alpine `_add_module`, a
  `docker-nginx/modules` directory.** All three build a module with
  `--add-dynamic-module` from a source tree. ngx_mruby would need a
  `config` in the tarball that runs the mruby build itself, and the pairing
  with the NDK of pkg-oss and of aports (v0.3.5 there) would need its own
  checks. Taken up when a user or a packager asks, on top of the tarball.
- **Docker Hub.** The images there are from 2019 to 2022 (2.5 of the plan);
  GHCR keeps the images, the attestations and the repository's permissions
  in one place, without another account or token.
- **More architectures** (armv7, ppc64le, s390x, riscv64): no free native
  runner, and the official image builds nginx for them from pkg-oss, not
  from nginx.org packages.
- **SLSA Build Level 3 with a reusable workflow**: Level 2 first; the
  workflow can move into a reusable workflow later without a change for
  users.

## 14. Sources

Read on 2026-12-03.

- nginx: https://nginx.org/en/download.html, https://nginx.org/en/CHANGES,
  https://nginx.org/en/CHANGES-1.30,
  https://github.com/nginx/nginx/blob/master/src/os/unix/ngx_dlopen.h,
  https://github.com/nginx/nginx/blob/master/src/core/ngx_module.c
- Official image: https://github.com/nginx/docker-nginx/tree/master/modules,
  https://github.com/nginx/docker-nginx/blob/master/modules/Dockerfile,
  https://github.com/nginx/docker-nginx/blob/master/mainline/debian/Dockerfile,
  https://github.com/nginx/docker-nginx/blob/master/mainline/alpine-slim/Dockerfile,
  https://github.com/nginx/docker-nginx/blob/master/stable/alpine/Dockerfile
- pkg-oss: https://github.com/nginx/pkg-oss/blob/master/build_module.sh,
  https://github.com/nginx/pkg-oss/blob/master/debian/Makefile,
  https://github.com/nginx/pkg-oss/blob/master/alpine/Makefile,
  https://github.com/nginx/pkg-oss/tree/master/contrib/src/ngx_devel_kit
- Alpine: https://github.com/alpinelinux/aports/blob/master/main/nginx/APKBUILD,
  https://pkgs.alpinelinux.org/packages?name=openssl&branch=v3.24
- Debian: https://packages.debian.org/trixie/libssl3t64
- Others: https://openresty.org/en/linux-packages.html,
  https://github.com/nginx/nginx-acme/releases/tag/v0.4.2,
  https://github.com/kjdev/nginx-auth-jwt/releases/tag/0.15.1
- GitHub: https://docs.github.com/en/actions/concepts/security/artifact-attestations,
  https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations,
  https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases,
  https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/preventing-changes-to-your-releases,
  https://github.blog/changelog/2025-10-28-immutable-releases-are-now-generally-available/,
  https://zenn.dev/shunsuke_suzuki/articles/github-immutable-release,
  https://docs.github.com/en/billing/concepts/product-billing/github-actions,
  https://docs.github.com/en/billing/concepts/product-billing/github-packages,
  https://docs.github.com/en/actions/reference/runners/github-hosted-runners,
  https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows,
  https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax,
  https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility,
  https://docs.github.com/en/packages/learn-github-packages/deleting-and-restoring-a-package
- This repository: `gh api repos/matsumotory/ngx_mruby` (the default
  branch), `.github/workflows/nginx-tests-nightly.yml` on `master`, the
  runs of `nginx-tests.yml` (`gh run list --workflow nginx-tests.yml`; the
  earliest is https://github.com/matsumotory/ngx_mruby/actions/runs/42604459453),
  and the log of the job `build (1.30.6, TRUE)` of run
  https://github.com/matsumotory/ngx_mruby/actions/runs/47083368245
