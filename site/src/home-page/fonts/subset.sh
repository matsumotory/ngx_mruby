#!/bin/sh
# Writes the four faces of the home pages beside this script: subsets of
# open fonts with only the characters that the pages use. Run it after a
# change of chars.txt, and commit what it writes. The build of the site does
# not run it.
#
#   sh src/home-page/fonts/subset.sh
#
# It needs curl, and Python 3 with fonttools and brotli (PYTHON names the
# interpreter, such as that of a virtual environment). fonttools 4.69.1 with
# brotli 1.2.1 wrote the files that are here and writes the same bytes
# again.
#
#   zen-kaku-gothic-new-500     the words: the characters of chars.txt
#   ngx-mono-500                version numbers and the command: ASCII
#   barlow-condensed-500, -600  the names painted on the machine: ASCII
#
# The originals come from the repository of Google Fonts at one commit, and
# their hashes are below: Zen Kaku Gothic New 1.002, IBM Plex Mono 2.3 and
# Barlow Condensed 1.408. SOURCE names another place with the same paths,
# such as file:///path/to/fonts for a checkout of that commit.
#
# All three are under the SIL Open Font License 1.1, whose text is beside
# them (OFL-*.txt); their copyright and license stay in the names of each
# file as well. A subset is a modified version, and IBM reserves the name
# "Plex" for its own: the subset is called ngx Mono.
set -eu

commit=d50d12f162efc7bde4ce60f64b03949c56c9f317
SOURCE=${SOURCE:-https://raw.githubusercontent.com/google/fonts/$commit}
PYTHON=${PYTHON:-python3}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/from" "$work/to"

# original PATH SHA256 NAME: takes a file, and stops unless it is the one
# that is named here.
original() {
  curl -fsSL -o "$work/from/$3" "$SOURCE/$1"
  "$PYTHON" -c 'import hashlib, sys
path, want = sys.argv[1:]
got = hashlib.sha256(open(path, "rb").read()).hexdigest()
sys.exit(None if got == want else f"subset.sh: {path} has the SHA-256 {got}, not {want}")' "$work/from/$3" "$2"
}
original ofl/zenkakugothicnew/ZenKakuGothicNew-Medium.ttf 651a3f7280b7f36262601ee76d8388a8dc4372dcc67aff025a608939a562b525 zen-kaku-gothic-new-500.ttf
original ofl/ibmplexmono/IBMPlexMono-Medium.ttf a9b4c49bb299e05b5f6c481e7fb5e78943d2793249a0c8874ab574a2d1ea6755 ngx-mono-500.ttf
original ofl/barlowcondensed/BarlowCondensed-Medium.ttf 262bd143292ce479ee0cd09a42b47ab173fca8e9c6eb5ed0b5c8a845bc371d17 barlow-condensed-500.ttf
original ofl/barlowcondensed/BarlowCondensed-SemiBold.ttf 7b619d14bc2327509a9ef32b0890f709626f7ecc9ff61191c2a4314c5499d2d9 barlow-condensed-600.ttf
original ofl/zenkakugothicnew/OFL.txt 0fac78a235c98d640cb06332eb5362c211d86fa03c011df438c35005d22ad2c7 OFL-zen-kaku-gothic-new.txt
original ofl/ibmplexmono/OFL.txt 7e6b2818edbd8f6a01ae80641cc8f16a51080d08fb4e532be3a0b6f74adb07da OFL-ibm-plex-mono.txt
original ofl/barlowcondensed/OFL.txt 186d750eb496a4c17a76385f82be6aea2ac1cf2de074a811d63786cf374ea73f OFL-barlow-condensed.txt

# subset NAME CHARACTERS: stops when the original has no such character. The
# names that stay are the family, the version, the copyright and the license.
subset() {
  "$PYTHON" -m fontTools.subset "$work/from/$1.ttf" "$2" --no-ignore-missing-unicodes \
    --layout-features=kern,mark,mkmk,ccmp,liga,locl --name-IDs=0,1,2,3,5,13,14 \
    --flavor=woff2 --output-file="$work/to/$1.woff2"
}
subset zen-kaku-gothic-new-500 --text-file="$here/chars.txt"
for face in ngx-mono-500 barlow-condensed-500 barlow-condensed-600; do
  subset "$face" --unicodes=U+0020-007E
done
"$PYTHON" - "$work/to/ngx-mono-500.woff2" <<'EOF_PYTHON'
import sys
from fontTools.ttLib import TTFont
font = TTFont(sys.argv[1], recalcTimestamp=False)
for record in font['name'].names:
    record.string = {1: 'ngx Mono', 3: 'ngxMono-Medium;subset'}.get(record.nameID, record.toUnicode())
font.save(sys.argv[1])
EOF_PYTHON

cp "$work"/to/*.woff2 "$work"/from/OFL-*.txt "$here/"
ls -l "$here"
