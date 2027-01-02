#!/bin/sh
#
# Installs packages on an Ubuntu runner of GitHub in a bounded time:
#
#   sh test/ci/apt_install.sh PACKAGE...
#
# apt gives up on a server that sends nothing (Acquire::http::Timeout, 15
# seconds in the image of the runner), and never on one that sends slowly: it
# has no lowest speed. The first mirror of the image's list leads to a server
# of the runner's region, and in some regions it sends so slowly that the
# packages take longer than the tests.
#
# So each try has a time limit, and the tries after the first leave out the
# first mirror of the list (/etc/apt/apt-mirrors.txt). What a try has
# downloaded stays, and the next one goes on from there.
#
# The limit stops apt-get only while it downloads. --download-only gives the
# lock of dpkg back before it downloads and never starts dpkg, which must not
# be stopped while it unpacks: the installation has no limit, and no network
# to wait for (--no-download). sudo starts timeout, not the other way round,
# because only root can send a signal to a process of root.
#
# APT_INSTALL_LIMITS and APT_MIRRORS are for test/ci/apt_install_test.sh.

set -eu

[ $# -gt 0 ] || { echo "usage: sh test/ci/apt_install.sh PACKAGE..." >&2; exit 2; }
mirrors=${APT_MIRRORS:-/etc/apt/apt-mirrors.txt}

download() {
    for limit in ${APT_INSTALL_LIMITS:-60 180 180}; do
        status=0
        sudo timeout -k 10 "$limit" apt-get -q -y "$@" || status=$?
        case $status in
            0) return 0 ;;
            124 | 137) echo "apt_install.sh: stopped after $limit seconds: apt-get $*" ;;
            *) echo "apt_install.sh: exit status $status: apt-get $*" ;;
        esac
        if [ -f "$mirrors" ]; then
            sudo sed -i '/priority:1$/d' "$mirrors"
        fi
    done
    echo "::error title=apt_install.sh::no try succeeded: apt-get $*"
    return 1
}

download update
download install --download-only "$@"
sudo apt-get -qq -y install --no-download "$@"
