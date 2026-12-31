# SPDX-License-Identifier: GPL-2.0-or-later
# Android version: make -C android NDK=... DEPS=...
# DEPS is the directory of the libraries built by android/deps.sh.
ARCH ?= aarch64
API ?= 37
NDK ?= $(error NDK must be set to the directory of the Android NDK)
DEPS ?= $(error DEPS must be set to the libraries built by deps.sh for $(ARCH))
BPFTOOL ?= bpftool
# directory of the Android SDK, which usually contains the NDK
SDK ?= $(abspath $(NDK)/../..)

TOOLS = $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin
CC = $(TOOLS)/$(ARCH)-linux-android$(API)-clang
STRIP = $(TOOLS)/llvm-strip
S = ../src
OUT = out/$(ARCH)

CFLAGS ?= -O2 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
	  -fstack-clash-protection
STD = -std=gnu23
# same as in ../Makefile, except -Wno-macro-redefined: paths.h includes lib/log.h before a
# file can define pr_fmt()
WARN = -Wall -Wextra -Wformat=2 -Wstrict-prototypes -Wmissing-prototypes \
       -Wold-style-definition -Wundef -Wvla \
       -Wcast-function-type -Wdate-time -Wenum-conversion \
       -Wimplicit-fallthrough -Wunused-const-variable -Wno-macro-redefined
VERSION ?= $(shell ./version.sh 2>/dev/null || echo unknown)

# older.h provides what bionic lacks, so that the files of src/ can be used unchanged.
ALL_CFLAGS = $(STD) -include older.h -iquote $(OUT) -iquote $(S) \
	     -isystem $(DEPS)/include $(CPPFLAGS) $(CFLAGS) $(WARN) \
	     -ffunction-sections -fdata-sections \
	     -DVERSION='"$(VERSION)"'
# for the files of this directory
OWN_CFLAGS = -include paths.h -include bpf/android.h \
	     -include $(OUT)/bpfroute.skel.h -DSHADOWSOCKS='"./shadowsocks"'
# --gc-sections removes functions of src/ that are not used on Android. Position-independent
# executables are not possible, as the C library of the NDK does not support static ones.
ALL_LDFLAGS = -static -Wl,--gc-sections,-z,relro,-z,now $(LDFLAGS) -L$(DEPS)/lib

SHARED = address addrs answers cache child conf dest dns domain entry fault \
	 hosts lex link map message nl parse pin publish records routing rule \
	 shadowsocks stats table upstream value vcalloc worker
LIB = $(wildcard $(S)/lib/*.c)
SOURCES = $(filter-out probe.c lookups.c,$(wildcard *.c)) $(LIB) \
	  $(filter $(SHARED:%=$(S)/%.c),$(wildcard $(S)/*.c))
HEADERS = $(wildcard *.h bpf/*.h $(S)/*.h $(S)/lib/*.h $(S)/bpf/*.h)

# main.c is included by probe.c
SS_SOURCES = probe.c $(LIB) $(filter-out %/main.c,$(wildcard $(S)/ss/*.c))
SS_HEADERS = older.h trial.h $(S)/ss/main.c $(wildcard $(S)/ss/*.h $(S)/lib/*.h) $(S)/bpf/origin.h

# The headers need the API level, which is not defined for the target bpf.
BPF_CFLAGS = -std=gnu23 -O2 -g -Wall -Wextra -mcpu=v3 -target bpf -include bpf/older.h \
	     -D__ANDROID_MIN_SDK_VERSION__=$(API) \
	     -isystem $(DEPS)/include -isystem $(LINUX) \
	     -isystem $(LINUX)/$(ARCH)-linux-android \
	     -ffile-prefix-map=$(CURDIR)=.
LINUX = $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include

all: $(OUT)/bpfroute $(OUT)/shadowsocks $(OUT)/resolve $(OUT)/lookups

# only written if the version has changed, so that dependent files are not always rebuilt
$(OUT)/version: FORCE
	@mkdir -p $(OUT)
	@echo '$(VERSION)' | cmp -s - $@ || echo '$(VERSION)' > $@

$(OUT)/bpfroute: $(SOURCES) $(HEADERS) $(OUT)/bpfroute.skel.h $(OUT)/version
	$(CC) $(ALL_CFLAGS) $(OWN_CFLAGS) $(SOURCES) -o $@ \
		$(ALL_LDFLAGS) -lbpf -lelf -lz

$(OUT)/shadowsocks: $(SS_SOURCES) $(SS_HEADERS) $(OUT)/version
	$(CC) $(ALL_CFLAGS) -iquote $(S)/ss $(SS_SOURCES) -o $@ $(ALL_LDFLAGS) -lcrypto

# dynamically linked with the binder library of the phone
$(OUT)/lookups: lookups.c $(LIB) $(HEADERS) $(OUT)/version
	$(CC) $(ALL_CFLAGS) lookups.c $(LIB) -o $@ -Wl,--gc-sections,-z,relro,-z,now $(LDFLAGS) \
		-lbinder_ndk

# dynamically linked with the C library of the phone, which sends queries to netd
RUST = resolver/target/$(ARCH)-linux-android/release/resolve
$(OUT)/resolve: $(wildcard resolver/Cargo.* resolver/src/*.rs resolver/src/*/*.rs)
	@mkdir -p $(OUT)
	$(MAKE) -C resolver ARCH=$(ARCH) API=$(API) NDK=$(NDK)
	cp $(RUST) $@

# executed by app_process. d8 does not support API 37 yet.
D8 = $(lastword $(sort $(wildcard $(SDK)/build-tools/*/d8)))
ANDROID_JAR = $(lastword $(sort $(wildcard $(SDK)/platforms/android-$(API)*/android.jar)))
$(OUT)/no-network.dex: NoNetwork.java
	@mkdir -p $(OUT)/classes
	javac -Xlint:all,-options --release 21 -cp $(ANDROID_JAR) -d $(OUT)/classes $<
	$(D8) --release --min-api 36 --lib $(ANDROID_JAR) --output $(OUT)/classes $(OUT)/classes/*.class
	mv $(OUT)/classes/classes.dex $@

$(OUT)/bpfroute.skel.h: $(OUT)/android.o $(OUT)/data.o
	$(BPFTOOL) gen object $(OUT)/bpf.o $^
	$(BPFTOOL) gen skeleton $(OUT)/bpf.o name bpfroute_bpf > $@

$(OUT)/android.o: bpf/android.bpf.c $(wildcard bpf/*.h $(S)/bpf/*.h)
	@mkdir -p $(OUT)
	$(TOOLS)/clang $(BPF_CFLAGS) -c $< -o $@

$(OUT)/data.o: $(S)/bpf/data.bpf.c $(wildcard bpf/*.h $(S)/bpf/*.h)
	@mkdir -p $(OUT)
	$(TOOLS)/clang $(BPF_CFLAGS) -c $< -o $@

# for clangd and check-style
compile_commands.json: $(OUT)/bpfroute.skel.h
	$(CC) $(ALL_CFLAGS) $(OWN_CFLAGS) -fsyntax-only -MJ $@.1 \
		$(filter-out probe.c lookups.c,$(wildcard *.c))
	$(CC) $(ALL_CFLAGS) -iquote $(S)/ss -fsyntax-only -MJ $@.2 probe.c
	$(CC) $(ALL_CFLAGS) -fsyntax-only -MJ $@.3 lookups.c
	$(TOOLS)/clang $(BPF_CFLAGS) -fsyntax-only -MJ $@.4 \
		$(wildcard bpf/*.bpf.c test/*.bpf.c)
	sed -e '1s/^/[/' -e '$$s/,$$/]/' $@.[1234] > $@
	rm $@.[1234]

# The checks of ../test/style/check.py. KERNEL: see there. Compiled for x86_64, as gcc and
# sparse of the host do not support aarch64.
check-style:
	$(MAKE) ARCH=x86_64 compile_commands.json
	test/style.py $(KERNEL)

# module package included in the app, which installs it with KernelSU
module: all $(OUT)/no-network.dex
	rm -rf $(OUT)/module
	mkdir -p $(OUT)/module/bin
	$(STRIP) -s -o $(OUT)/module/bin/bpfroute $(OUT)/bpfroute
	$(STRIP) -s -o $(OUT)/module/bin/shadowsocks $(OUT)/shadowsocks
	$(STRIP) -s -o $(OUT)/module/bin/resolve $(OUT)/resolve
	$(STRIP) -s -o $(OUT)/module/bin/lookups $(OUT)/lookups
	cp $(OUT)/no-network.dex $(OUT)/module/bin/
	sed 's/@VERSION@/$(VERSION)/; s/@CODE@/$(shell git rev-list --count HEAD)/' \
		module/module.prop.in > $(OUT)/module/module.prop
	cp -r module/*.sh module/initrc $(OUT)/module/
	cd $(OUT)/module && sha256sum bin/* initrc/* $(notdir $(filter-out %/customize.sh,$(wildcard module/*.sh))) > sha256sums
	rm -f $(OUT)/module.zip
	cd $(OUT)/module && zip -qrX ../module.zip .

# files required by test/run.py
test: module $(OUT)/clat.o $(OUT)/local.o $(OUT)/qos.o $(OUT)/tls.pem

$(OUT)/clat.o $(OUT)/local.o $(OUT)/qos.o: $(OUT)/%.o: test/%.bpf.c
	$(TOOLS)/clang $(BPF_CFLAGS) -c $< -o $@

# CA trusted by the phone in the test, and the certificate it has signed for the encrypted
# resolver. other.pem is self-signed.
$(OUT)/tls.pem: test/tls.cnf
	@mkdir -p $(OUT)
	openssl req -x509 -config $< -extensions ca -subj /CN=trusted -keyout $(OUT)/ca.key -out $(OUT)/ca.pem 2>&1
	for of in tls other; do \
		sign="-CA $(OUT)/ca.pem -CAkey $(OUT)/ca.key"; \
		[ $$of = tls ] || sign=; \
		openssl req -x509 -config $< -extensions resolver -subj /CN=dns.example \
			$$sign -keyout $(OUT)/key -out $(OUT)/crt 2>&1 && \
		cat $(OUT)/key $(OUT)/crt > $(OUT)/$$of.pem || exit 1; \
	done
	rm $(OUT)/ca.key $(OUT)/key $(OUT)/crt

clean:
	rm -rf out compile_commands.json

FORCE:

.PHONY: all module test compile_commands.json clean FORCE
