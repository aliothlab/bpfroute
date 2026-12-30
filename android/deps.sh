#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Builds static libraries that Android does not provide, with the compiler of the
# NDK: libbpf with libelf and zlib for bpfroute, and libcrypto for its
# shadowsocks client.
#
#	android/deps.sh NDK ARCH SOURCES PREFIX
#
# ARCH is aarch64, or x86_64 for an emulator. SOURCES is the directory of the
# source archives. Missing ones are downloaded.
set -eu

test $# -eq 4 || { sed -n '3,11s/^# \{0,1\}//p' "$0" >&2; exit 2; }
ndk=$(realpath "$1") arch=$2
mkdir -p "$3" "$4"
sources=$(realpath "$3") prefix=$(realpath "$4")
api=37

elfutils=elfutils-0.197
zlib=zlib-1.4
openssl=openssl-4.1.1
libbpf=v1.8.0

export ANDROID_NDK_ROOT="$ndk"
PATH="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
CC=$arch-linux-android$api-clang
CFLAGS="-O2 -g -fPIC -ffunction-sections -fdata-sections -fstack-protector-strong"
jobs=$(nproc)

fetch() # FILE URL SHA256
{
	test -e "$sources/$1" || {
		curl -fsSL --retry 5 -o "$sources/$1.part" "$2"
		mv "$sources/$1.part" "$sources/$1"
	}
	echo "$3  $sources/$1" | sha256sum -c --quiet
}

fetch $elfutils.tar.bz2 \
	https://sourceware.org/elfutils/ftp/${elfutils#*-}/$elfutils.tar.bz2 \
	1fdf525f22dcf796d99a99ba3ea00a1f7b1ae5421bc62e8443a708920b99b904
fetch $zlib.tar.gz \
	https://github.com/madler/zlib/releases/download/v${zlib#*-}/$zlib.tar.gz \
	02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584
fetch $openssl.tar.gz \
	https://github.com/openssl/openssl/releases/download/$openssl/$openssl.tar.gz \
	cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
test -e "$sources/libbpf" ||
	git -c advice.detachedHead=false clone -q --depth 1 -b $libbpf \
		https://github.com/libbpf/libbpf "$sources/libbpf"

build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
cd "$build"

tar xf "$sources/$zlib.tar.gz"
(
	cd $zlib
	CHOST=$arch-linux-android CC=$CC AR=llvm-ar RANLIB=llvm-ranlib \
		CFLAGS=$CFLAGS ./configure --static --prefix="$prefix" >/dev/null
	make -j"$jobs" libz.a >/dev/null
	install -Dm644 -t "$prefix/lib" libz.a
	install -Dm644 -t "$prefix/include" zlib.h zconf.h
)

# Only libelf is built, without configure, which requires argp, fts and obstack.
# They are missing in bionic, and libelf does not use them. crc32() is also
# provided by zlib.
tar xf "$sources/$elfutils.tar.bz2"
(
	cd $elfutils
	cat > config.h <<-'EOF'
	#define _GNU_SOURCE 1
	#define HAVE_CONFIG_H 1
	#define HAVE_ERR_H 1
	#define HAVE_VISIBILITY 1
	#define HAVE_BUILTIN_POPCOUNT 1
	#define HAVE_FALLTHROUGH 1
	#define HAVE_DECL_MEMPCPY 1
	#define HAVE_DECL_POWEROF2 1
	#define HAVE_DECL_REALLOCARRAY 1
	#define HAVE_DECL_RAWMEMCHR 0
	#define HAVE_MREMAP 1
	#define STRERROR_R_CHAR_P 1
	#define SIZEOF_LONG __SIZEOF_LONG__
	#define PACKAGE_NAME "elfutils"
	#define PACKAGE_VERSION "0.197"
	#define _(s) (s)
	#define N_(s) (s)
	#include <eu-config.h>
	EOF
	# <libintl.h> is missing in bionic as well
	mkdir -p compat
	echo '#define dgettext(d, s) (s)' > compat/libintl.h
	for f in libelf/*.c lib/next_prime.c lib/eu-search.c; do
		case $f in
		*/dwelf_*|*_lzma.c) continue ;;
		esac
		echo "$f"
	done | xargs -P "$jobs" -I{} sh -c \
		'$0 -std=gnu11 $1 -w -DHAVE_CONFIG_H -DNDEBUG -I. -Icompat -Ilib -Ilibelf -I"$2/include" -c "{}" -o "$(echo {} | tr / _).o"' \
		"$CC" "$CFLAGS" "$prefix"
	rm -f "$prefix/lib/libelf.a"
	llvm-ar rcs "$prefix/lib/libelf.a" ./*.o
	install -Dm644 -t "$prefix/include" libelf/libelf.h libelf/gelf.h \
		libelf/elf.h
)

make -C "$sources/libbpf/src" -j"$jobs" BUILD_STATIC_ONLY=1 \
	OBJDIR="$build/libbpf" DESTDIR= PREFIX="$prefix" \
	LIBDIR="$prefix/lib" INCLUDEDIR="$prefix/include" UAPIDIR="$prefix/include" \
	CC=$CC AR=llvm-ar CFLAGS="$CFLAGS -I$prefix/include" NO_PKG_CONFIG=1 \
	install install_uapi_headers >/dev/null

tar xf "$sources/$openssl.tar.gz"
(
	cd $openssl
	case $arch in
	aarch64) target=android-arm64 ;;
	*) target=android-$arch ;;
	esac
	# Configure reads the API level from CPPFLAGS. The compiler has already defined
	# it. asn1.h uses the attribute nonstring for a pointer, which clang only
	# supports for arrays.
	CPPFLAGS="-U__ANDROID_API__ -D__ANDROID_API__=$api" \
	./Configure $target -Wno-ignored-attributes --prefix="$prefix" \
		--libdir=lib no-shared no-apps no-docs no-tests no-dso \
		no-module no-legacy no-tls no-dtls no-quic \
		no-cmp no-cms no-ct no-ts no-ocsp no-srp no-psk no-sock \
		no-autoload-config no-ui-console \
		-ffunction-sections -fdata-sections >/dev/null
	# c suppresses the message of ar about creating an archive
	make -j"$jobs" ARFLAGS=rcs build_generated >/dev/null
	make -j"$jobs" ARFLAGS=rcs libcrypto.a >/dev/null
	install -Dm644 -t "$prefix/lib" libcrypto.a
	rm -rf "$prefix/include/openssl"
	cp -r include/openssl "$prefix/include/"
)
