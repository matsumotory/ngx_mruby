#!/bin/sh
# Writes the four files of ngx Sans beside this script, for the home pages on a
# system without Hiragino Sans: letters of Noto Sans JP. Run it after a change of
# one of the texts, and commit what it writes. The build of the site does not run
# it.
#
#   sh src/home-page/fonts/make.sh
#
#   ngx-sans-500, ngx-sans-700               the characters of chars.txt
#   ngx-sans-first-500, ngx-sans-first-700   those of the first screen, in
#                                            first-500.txt and first-700.txt
#
# The two of the first screen are a part of the page itself, so that its first
# paint has these letters. The others are files that the page loads.
#
# It takes Noto Sans JP from the package @fontsource-variable/noto-sans-jp of
# site/package.json (npm ci), and needs Python 3 with fonttools and brotli
# (PYTHON names the interpreter, such as that of a virtual environment).
# fonttools 4.69.1 with brotli 1.2.1 wrote the files that are here, and writes
# the same bytes again.
#
# Noto Sans JP is under the SIL Open Font License 1.1 (OFL-noto-sans-jp.txt).
# Its copyright and the address of its license stay in the names of each file.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
"${PYTHON:-python3}" "$here/sans.py" "$here/../../../node_modules/@fontsource-variable/noto-sans-jp/files" "$here"
ls -l "$here"/*.woff2
