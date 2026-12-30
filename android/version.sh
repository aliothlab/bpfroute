#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Prints the version of the module and the app: the last release and the number of
# commits since then. Releases for Android have annotated tags android-v…, those
# of main v…. Before the first Android release, the last release of main is used.
# The prefix is removed, because programs that install updates, such as Obtainium, only
# compare version names that start with a number.
set -eu

cd "$(dirname "$0")"
version=$(git describe --dirty --match 'android-v*' 2>/dev/null) ||
	version=$(git describe --tags --always --dirty --match 'v*')
version=${version#android-}
echo "${version#v}"
