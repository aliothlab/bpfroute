# SPDX-License-Identifier: GPL-2.0-or-later
# The version for Android phones: make -C android NDK=... DEPS=...
# DEPS has the libraries, which android/deps.sh builds.
ARCH ?= aarch64
API ?= 37
NDK ?= $(error NDK is where the Android NDK is)
DEPS ?= $(error DEPS is where deps.sh put the libraries for $(ARCH))
BPFTOOL ?= bpftool

TOOLS = $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin
CC = $(TOOLS)/$(ARCH)-linux-android$(API)-clang
STRIP = $(TOOLS)/llvm-strip
S = ../src
OUT = out/$(ARCH)

CFLAGS ?= -O2 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
	  -fstack-clash-protection
STD = -std=gnu23
# as ../Makefile has it, but for macros: paths.h reads lib/log.h before a file can say
# what its pr_fmt() is
WARN = -Wall -Wextra -Wformat=2 -Wstrict-prototypes -Wmissing-prototypes \
       -Wold-style-definition -Wundef -Wvla \
       -Wcast-function-type -Wdate-time -Wenum-conversion \
       -Wimplicit-fallthrough -Wunused-const-variable -Wno-macro-redefined
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || \
		   echo unknown)

# What src/ takes for granted comes first, so that its files are used as they are.
ALL_CFLAGS = $(STD) -include older.h -iquote $(OUT) -iquote $(S) \
	     -isystem $(DEPS)/include $(CPPFLAGS) $(CFLAGS) $(WARN) \
	     -ffunction-sections -fdata-sections \
	     -DVERSION='"$(VERSION)"'
# those of the files here
OWN_CFLAGS = -include paths.h -include bpf/android.h \
	     -include $(OUT)/bpfroute.skel.h -DSHADOWSOCKS='"./shadowsocks"'
# What a file of src/ does for Arch alone, and what only that needs, is left out:
# --gc-sections. The C library of the NDK cannot start a static program at another
# address.
ALL_LDFLAGS = -static -Wl,--gc-sections,-z,relro,-z,now $(LDFLAGS) -L$(DEPS)/lib

SHARED = address addrs answers cache child conf dest dns domain entry fault \
	 hosts lex link map message nl parse pin publish records routing rule \
	 shadowsocks stats table upstream value vcalloc worker
LIB = $(wildcard $(S)/lib/*.c)
SOURCES = $(filter-out probe.c,$(wildcard *.c)) $(LIB) \
	  $(filter $(SHARED:%=$(S)/%.c),$(wildcard $(S)/*.c))
HEADERS = $(wildcard *.h bpf/*.h $(S)/*.h $(S)/lib/*.h $(S)/bpf/*.h)

# main.c is in probe.c
SS_SOURCES = probe.c $(LIB) $(filter-out %/main.c,$(wildcard $(S)/ss/*.c))
SS_HEADERS = older.h trial.h $(S)/ss/main.c $(wildcard $(S)/ss/*.h $(S)/lib/*.h) $(S)/bpf/origin.h

# The headers want to know the version of Android, which a target of bpf has not.
BPF_CFLAGS = -std=gnu23 -O2 -g -Wall -Wextra -mcpu=v3 -target bpf -include bpf/older.h \
	     -D__ANDROID_MIN_SDK_VERSION__=$(API) \
	     -isystem $(DEPS)/include -isystem $(LINUX) \
	     -isystem $(LINUX)/$(ARCH)-linux-android \
	     -ffile-prefix-map=$(CURDIR)=.
LINUX = $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include

all: $(OUT)/bpfroute $(OUT)/shadowsocks $(OUT)/resolve

# written only when it is another one, and then what has it in it is built again
$(OUT)/version: FORCE
	@mkdir -p $(OUT)
	@echo '$(VERSION)' | cmp -s - $@ || echo '$(VERSION)' > $@

$(OUT)/bpfroute: $(SOURCES) $(HEADERS) $(OUT)/bpfroute.skel.h $(OUT)/version
	$(CC) $(ALL_CFLAGS) $(OWN_CFLAGS) $(SOURCES) -o $@ \
		$(ALL_LDFLAGS) -lbpf -lelf -lz

$(OUT)/shadowsocks: $(SS_SOURCES) $(SS_HEADERS) $(OUT)/version
	$(CC) $(ALL_CFLAGS) -iquote $(S)/ss $(SS_SOURCES) -o $@ $(ALL_LDFLAGS) -lcrypto

# with the C library of the phone, which knows how to ask netd
RUST = resolver/target/$(ARCH)-linux-android/release/resolve
$(OUT)/resolve: $(wildcard resolver/Cargo.* resolver/src/*.rs resolver/src/*/*.rs)
	@mkdir -p $(OUT)
	$(MAKE) -C resolver ARCH=$(ARCH) API=$(API) NDK=$(NDK)
	cp $(RUST) $@

$(OUT)/bpfroute.skel.h: $(OUT)/android.o $(OUT)/data.o
	$(BPFTOOL) gen object $(OUT)/bpf.o $^
	$(BPFTOOL) gen skeleton $(OUT)/bpf.o name bpfroute_bpf > $@

$(OUT)/android.o: bpf/android.bpf.c $(wildcard bpf/*.h $(S)/bpf/*.h)
	@mkdir -p $(OUT)
	$(TOOLS)/clang $(BPF_CFLAGS) -c $< -o $@

$(OUT)/data.o: $(S)/bpf/data.bpf.c $(wildcard bpf/*.h $(S)/bpf/*.h)
	@mkdir -p $(OUT)
	$(TOOLS)/clang $(BPF_CFLAGS) -c $< -o $@

# for editors, and for clangd in them
compile_commands.json: $(OUT)/bpfroute.skel.h
	$(CC) $(ALL_CFLAGS) $(OWN_CFLAGS) -fsyntax-only -MJ $@.1 \
		$(filter-out probe.c,$(wildcard *.c))
	$(CC) $(ALL_CFLAGS) -iquote $(S)/ss -fsyntax-only -MJ $@.2 probe.c
	$(TOOLS)/clang $(BPF_CFLAGS) -fsyntax-only -MJ $@.3 \
		$(wildcard bpf/*.bpf.c test/*.bpf.c)
	sed -e '1s/^/[/' -e '$$s/,$$/]/' $@.[123] > $@
	rm $@.[123]

# What ../test/style/check.py has for src/, KERNEL as there. The options are those for
# x86_64, which gcc and sparse of the PC know.
check-style:
	$(MAKE) ARCH=x86_64 compile_commands.json
	test/style.py $(KERNEL)

# what app/ has in it and gives to KernelSU
module: all
	rm -rf $(OUT)/module
	mkdir -p $(OUT)/module/bin
	$(STRIP) -s -o $(OUT)/module/bin/bpfroute $(OUT)/bpfroute
	$(STRIP) -s -o $(OUT)/module/bin/shadowsocks $(OUT)/shadowsocks
	$(STRIP) -s -o $(OUT)/module/bin/resolve $(OUT)/resolve
	sed 's/@VERSION@/$(VERSION)/; s/@CODE@/$(shell git rev-list --count HEAD)/' \
		module/module.prop.in > $(OUT)/module/module.prop
	cp -r module/*.sh module/initrc $(OUT)/module/
	cd $(OUT)/module && sha256sum bin/* initrc/* $(notdir $(filter-out %/customize.sh,$(wildcard module/*.sh))) > sha256sums
	rm -f $(OUT)/module.zip
	cd $(OUT)/module && zip -qrX ../module.zip .

# what test/run.py needs besides the module
test: module $(OUT)/clat.o $(OUT)/local.o $(OUT)/qos.o $(OUT)/tls.pem

$(OUT)/clat.o $(OUT)/local.o $(OUT)/qos.o: $(OUT)/%.o: test/%.bpf.c
	$(TOOLS)/clang $(BPF_CFLAGS) -c $< -o $@

# Who the phone of the test trusts, and a resolver by TLS that it has signed. other.pem
# is one of nobody's.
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
