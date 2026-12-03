# Distribution: images on GHCR and a release source tarball

Status: proposed on 2026-12-03 for step 5 of section 6 of
[the plan](v3-plan.md), distribution (Pillar D). Not implemented, and not
decided: section 11 separates what is already decided, what this proposal
proposes, and what the owner decides. Facts cite a file of this repository
or a source of section 14, read on 2026-12-03. Statements marked
"unverified" come from reading code and documentation only and are checked
first by the pull request that implements this proposal (section 12).

## 1. What users get

Today a user of 3.x builds nginx and ngx_mruby together from source
([docs/install](../install/README.md)): Ruby with rake, bison, a C compiler
and the development headers of OpenSSL, PCRE and zlib, a build that clones
the third-party mrbgems from GitHub, and a few minutes of compilation. A
dynamic module only loads into the nginx binary that was built with it, so
the guide says not to copy it into another nginx. The releases on GitHub
have no assets, and the Docker image of the separate `docker-ngx_mruby`
repository is historical (`docs/install/README.md`, "Playing with an
example Docker image").

With this proposal, a 3.x release (from the first pre-release after the
implementation, decision 4 of section 11) gives users three more ways:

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
third-party mrbgems inside (decision 6), so that such a build does not need
GitHub at build time.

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
| pkg-oss `build_module.sh` | deb, rpm or apk of a third-party module, for a given nginx version | the user; the script needs a module whose `config` uses `auto/module` |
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
- Cost: standard GitHub-hosted runners are free for public repositories,
  and the public-repository runners include `ubuntu-24.04-arm` (4 CPUs,
  16 GB). GHCR storage and transfer are free for public packages, with a
  notice of at least one month before that changes. Larger runners are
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
- **A configured tree.** nginx's build reads ngx_mruby's `config`, which
  `./configure` generates from `config.in` after mruby is built with rake
  (`config.in`, `Makefile.in`). So `--add-dynamic-module=<a checkout>`
  alone, which is what `build_module.sh`, `docker-nginx/modules` and
  aports do, does not build ngx_mruby; the build runs `./configure` and
  the mruby build first, as `build.sh` does.
- **The gems.** The build clones the third-party mrbgems from GitHub at the
  commits of `build_config.rb.lock` (`docs/install/README.md`, "Gem
  commits"). Debian Policy forbids network access during a package build
  (3.7 of the plan).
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
| Source tarball with the third-party mrbgems inside | asset of the GitHub release, `ngx_mruby-<version>.tar.gz` | each 3.x release and pre-release that has images |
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
  ([SECURITY.md](../../SECURITY.md#supported-versions)).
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
   ngx_mruby's `./configure` and the mruby build at the commits of the gem
   lock; configures nginx with the arguments that `nginx -V` of the image
   prints (so `--with-compat` and the same options as the official
   binary), plus `--add-dynamic-module` for NDK and for ngx_mruby; and runs
   `make modules`. This is what `build_module.sh` does with a package's
   arguments, without its packaging.
2. Final, `FROM` the same image: copies the two `.so` files and adds the
   `load_module` lines.

The release builds of the repository (`test/build_release.sh`) use
`-O2 -g` without `MRB_GC_STRESS` and without `--with-debug`; the images use
the same compiler flags for ngx_mruby and mruby, and the flags of the
official binary (`--with-cc-opt` of `nginx -V`) for nginx's part.

### 5.2 Workflows and when they run

| Workflow | Runs on | Does |
|---|---|---|
| Source tarball (`workflow_dispatch` with the input `release`) | the session, after it created the draft release | checks out the target commit of the draft, makes the tarball with the gems of `build_config.rb.lock`, builds it once without network in a container to check it, attests it, and uploads it to the draft |
| Images | the push of a `v3.*` tag; a daily schedule; `workflow_dispatch` (with an input to build without pushing) | builds the cells (2 nginx versions × 2 libcs × 2 architectures), runs the check of section 6 on each, pushes each image by digest, attests provenance and SBOM, then writes the manifest lists and the tags |

The daily schedule compares the digest of `nginx:mainline`, `nginx:stable`
and their `-alpine` images with the label `org.opencontainers.image.base.digest`
of the newest images of ngx_mruby, and builds the cells whose base changed:
a new nginx patch, or a rebuild of the official image for its base
(decision 3). It builds nothing when nothing changed.

Rules for the workflows: actions pinned by SHA, and checked by zizmor like
the other workflows; `contents: read` at the top and the write permissions
only on the jobs that publish (`packages: write`, `id-token: write`,
`attestations: write`; `contents: write` only for the upload to the draft);
`GITHUB_TOKEN` only, no other secret; no `pull_request` or
`pull_request_target` trigger. They do not run on pull requests: their
author builds locally (section 6), and "Run workflow" on the branch without
pushing builds the cells that the machine does not have.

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
dynamic module too (proposed: a change of `test.sh` in the implementing
pull request; `build.sh`, which users run, keeps NDK static unless that
pull request writes a release note for the change).

How this follows "CI is limited to what cannot run locally" (AGENTS.md,
"Branches and pull requests"): the images are a deploy, like the deploy of
`site.yml`, and not a repetition of local tests. An image built on a
machine and pushed by hand would carry no attestation, so the published
build has to run on GitHub's runner; the one check per cell is what makes
a broken build fail before it is published. Locally, the author of a change
to the Dockerfile or the workflows builds the cells that the machine runs
(on Apple silicon, the arm64 images of both libcs natively; amd64 in a
container under emulation), runs the same check script, and runs zizmor.

## 7. Provenance, SBOM and Immutable Releases

- Every image digest gets a provenance attestation and an SBOM (SPDX JSON,
  made from the image), both pushed to GHCR beside the image. The tarball
  gets a provenance attestation. `gh attestation verify` checks them, and
  the release body and the install guide show the command.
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
  ([docs/releases/README.md](../releases/README.md), "Security fixes")
  keeps working.

## 8. The release procedure

The implementing pull request changes "Before the tag" and "The GitHub
release" of [docs/releases/README.md](../releases/README.md) for 3.x
releases. After the owner's go-ahead, the session:

1. creates the release as a draft at the commit where the check ends
   (`gh release create <tag> --draft --target <commit> ...`; a draft creates
   no tag yet);
2. starts the source tarball workflow for that draft and waits for it;
3. checks the asset (`gh attestation verify` on the downloaded tarball, and
   its size and file list against the commit);
4. publishes the draft (`gh release edit <tag> --draft=false`), which
   creates the tag and starts `test.yml` on the tag, as today, and the
   images workflow;
5. waits for the images workflow, and checks one image per libc with
   `gh attestation verify` and the check script of section 6;
6. starts `site.yml` as today.

For a release with a security fix, steps 2 to 4 come right after the
owner merged the fix from the private fork, so the time between the public
fix and the release grows by the run of the tarball workflow (about five
minutes, section 9). The images follow the tag as for other releases.

## 9. CI time and cost

Measured: in run
[47083368245](https://github.com/matsumotory/ngx_mruby/actions/runs/47083368245)
(2026-12-03, #917), the dynamic cell `build (1.30.6, TRUE)` built mruby with
the gems, nginx and `ngx_http_mruby_module.so` in 2 minutes 36 seconds
(10:12:12 to 10:14:48 UTC), and its whole job took 6 minutes 23 seconds,
of which 70 seconds built OpenSSL from source and about 20 seconds ran the
tests. Estimated from it, not measured: one image cell takes about 5
minutes (the base image pull, the packages, the same build with
`make modules` instead of the whole nginx, the check), and the tarball
workflow about 5 minutes. The implementing pull request measures them.

| Event | Cells | Runner minutes (estimate) | Time until the images exist |
|---|---|---|---|
| A 3.x tag | 8 image cells + 1 tarball job | about 45 | about 10 minutes after the tag; the tarball before it |
| A new nginx patch of one line | 4 | about 20 | the next daily run, plus about 10 minutes |
| A rebuild of an official base image | the cells of that base | up to about 40 | the same |
| A day without changes | 1 job that compares digests | about 1 | — |

With about three nginx versions a month (2.1), the nginx patches alone come
to about 60 runner minutes a month; the rebuilds of the official base images
add to it, and their frequency is not measured. All of it runs on standard
runners of a public repository and is free, and GHCR is free for public
images (2.3). No job is added to `test.yml` or to `ci-ok`, so pull requests
take as long as today.

## 10. 2.x

Proposed: no images and no tarball for 2.x. The 2.x line puts
compatibility first and takes stability and security fixes (AGENTS.md,
"Branches and pull requests"); a new way to install is a new feature, which
goes to `next`. `master` commits no gem lock, so a 2.x build takes the heads
of the gems' branches, and its provenance would not name the gem commits.
2.x support ends twelve months after 3.0.0 (decision 11 of the plan). Users
of 2.x keep building from source.

## 11. Decided, proposed, and for the owner

Decided earlier, and followed here: the dynamic module as the default
artifact and no binary of the static build (decision 4 of the plan); nginx
1.30 and 1.31 (decision 2); OpenSSL 3.5 as the baseline (decision 3); the
release procedure with the owner's go-ahead for each release, and tags only
through `gh release create` (AGENTS.md, "Branches and pull requests").

Proposed by this document, and changed through its review: the artifacts
and tags of section 4, the build of section 5.1, the workflows of 5.2, the
checks of section 6, the release steps of section 8, and the pull request
of section 12.

For the owner to decide:

1. **The `.so` of each nginx version is delivered in the images, not as
   release assets.** Recommended: yes. Reason: nineteen nginx versions in
   six and a half months, and a release cannot take assets after it is
   published under Immutable Releases (2.1, 2.3). Cost: users who want
   only the file copy it out of the image. Reversible: release assets can
   be added later for releases that are not published yet.
2. **Turn on Immutable Releases for the repository**, before the first
   release with the tarball. Recommended: yes. Reason: it locks the assets
   and the tag that the attestations name, and enforces "never rename a
   tag" (#527). Cost: none in money; an asset that was forgotten needs a
   new version. Reversible for later releases only: releases published
   while it is on stay immutable, and their tag names cannot be reused.
   It is a setting of the repository, which the owner changes.
3. **When images are rebuilt.** Recommended: when the digest of the official
   base image changes (a new nginx patch or a rebuild of the base), checked
   daily; the fixed tag is then pushed again with the new digest and its
   own attestation, as the official image does with its tags, and users
   who need a fixed image pin the digest. The alternative is to build only
   for new nginx versions and keep every fixed tag on its first digest:
   fewer builds, but the images keep the base's packages from the day of
   the build. Cost of the recommendation: up to about 40 runner minutes per
   base rebuild, free. Reversible: the schedule is a line of the workflow.
4. **From which release images are published.** Recommended: from the first
   pre-release after the implementing pull request is merged, with fixed
   tags only, and the moving tags from 3.0.0. Reason: the Getting Started
   of the site (Pillar F, `site.md`) can then run v3 without compiling, and
   pre-release users report problems before 3.0.0. Cost: about 45 runner
   minutes per pre-release, free. Reversible: images of a pre-release can
   be deleted.
5. **2.x.** Recommended: no images and no tarball (section 10). Reversible:
   the workflows could later take `v2.*` tags.
6. **A source tarball with the gems inside, on each release.** Recommended:
   yes, in the same pull request. Reason: it is the input that the
   provenance names, it builds without GitHub at build time, and it keeps a
   release's source stable when a tag of a gem moves. Cost: about 5 runner
   minutes per release, and one more step before publishing (section 8).
   Reversible: later releases can leave it out.

## 12. The pull request that implements it

One pull request to `next` after the owner's decisions: the Dockerfile,
the check script, the two workflows, the change of `test.sh` that loads NDK
as a dynamic module in the dynamic cell, a category for the new files in
`test/ci/changes.sh` (an unknown top-level directory counts as `code`
today and starts the build matrix) with its test, "Installing the image"
in `docs/install/README.md`, the release steps in
`docs/releases/README.md`, a section in `docs/test/README.md`, the entry
under "Build and test changes" of `docs/releases/v3.0.0.md` and `.ja.md`,
the Pillar D rows and step 5 of the plan, `docs/HANDOFF.md`, and this file
moved to `docs/proposals/archive/`. It first checks the unverified point of
2.4 (ngx_mruby with NDK as a module, in both official images); if that
fails, it stops and the owner gets the alternatives (NDK linked into the
module, or the `mruby_set` path without NDK). The images are pushed for the
first time by the first release after its merge (decision 4). Turning on
Immutable Releases is the owner's step, before that release.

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
  https://docs.github.com/en/actions/reference/runners/github-hosted-runners
