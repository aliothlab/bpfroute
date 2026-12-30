#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Builds each commit and runs the tests that do not require a phone. Parts that a
# commit does not change are skipped. Stops at the first failure. The tests of the
# engine require root. Usage: NDK=... DEPS=... commits.sh RANGE
set -eu
: "${NDK:?}" "${DEPS:?}"
commits=$(git rev-list --reverse "$1")
tree=$(mktemp -d)
trap 'git worktree remove --force "$tree"' EXIT
git worktree add --quiet --detach "$tree"
before=

changes() {
	[ -z "$before" ] || ! git -C "$tree" diff --quiet "$before" "$commit" -- "$@"
}

for commit in $commits; do
	git -C "$tree" checkout --quiet "$commit"
	git -C "$tree" log -1 --format='== %h %s'
	if changes Makefile src android ':!android/app'; then
		make -C "$tree/android" -j"$(nproc)" NDK="$NDK" DEPS="$DEPS" module
	fi
	# a test of the engine reads Tunnel.kt
	if changes android/resolver android/app/engine android/app/src/main/kotlin; then
		cargo test --manifest-path "$tree/android/app/engine/Cargo.toml"
	fi
	if changes android/resolver android/app; then
		gradle --console=plain -p "$tree/android/app" testDebugUnitTest lintRelease
	fi
	before=$commit
done
