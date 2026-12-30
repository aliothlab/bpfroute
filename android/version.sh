#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Prints the version of the module and the app: the last release and the number of
# commits since then, or only the commit if there is no release. The tags of releases are
# annotated: android-v…. The prefix is removed, because programs that install updates,
# such as Obtainium, only compare version names that start with a number.
set -eu

cd "$(dirname "$0")"
version=$(git describe --always --dirty --match 'android-v*')
echo "${version#android-v}"
