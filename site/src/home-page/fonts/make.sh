#!/bin/sh
# Writes ngx-sans-500.woff2 and ngx-sans-700.woff2 beside this script: the
# characters of chars.txt from Noto Sans JP, for the home pages on a system
# without Hiragino Sans. Run it after a change of chars.txt, and commit what it
# writes. The build of the site does not run it.
#
#   sh src/home-page/fonts/make.sh
#
# It takes Noto Sans JP from the package @fontsource-variable/noto-sans-jp of
# site/package.json (npm ci), and needs Python 3 with fonttools and brotli
# (PYTHON names the interpreter, such as that of a virtual environment).
# fonttools 4.69.1 with brotli 1.2.1 wrote the files that are here, and writes
# the same bytes again.
#
# Noto Sans JP is under the SIL Open Font License 1.1 (OFL-noto-sans-jp.txt).
# Its copyright and license stay in the names of each file.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
"${PYTHON:-python3}" "$here/sans.py" "$here/../../../node_modules/@fontsource-variable/noto-sans-jp/files" "$here/chars.txt" "$here"
ls -l "$here"/*.woff2
