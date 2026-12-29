#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Prints the version of the module and of the app: how many commits there are
# since which release. A release for the phone has an annotated tag android-v…,
# those of main are v…. Until there is one, it counts from the last of main.
set -eu

cd "$(dirname "$0")"
version=$(git describe --dirty --match 'android-v*' 2>/dev/null) ||
	version=$(git describe --tags --always --dirty --match 'v*')
echo "${version#android-}"
