# do not keep incomplete targets of failed commands
.DELETE_ON_ERROR:

PREFIX ?= /usr
CC ?= cc
CLANG ?= clang
BPFTOOL ?= bpftool
CFLAGS ?= -O2 -g -Wp,-D_FORTIFY_SOURCE=3 -fstack-protector-strong \
	  -fstack-clash-protection
LDFLAGS ?= -Wl,-z,relro,-z,now

# the defaults of gcc and clang differ
STD = -std=gnu23
# The warnings of the kernel: scripts/Makefile.warn with W=1, and
# tools/scripts/Makefile.include. make check-style compares them with the installed
# kernel. -Wformat=2, -Wvla and -Wswitch-enum are additional.
WARN = -Wall -Wextra -Wformat=2 -Wformat-signedness -Wundef -Wvla \
       -Wcast-function-type -Wdate-time -Wenum-conversion \
       -Wimplicit-fallthrough -Wunused-const-variable -Wmissing-include-dirs \
       -Wbad-function-cast -Wdeclaration-after-statement -Winit-self \
       -Wmissing-declarations -Wmissing-prototypes -Wnested-externs \
       -Wold-style-definition -Wpacked -Wredundant-decls -Wshadow \
       -Wstrict-prototypes -Wswitch-default -Wswitch-enum -Wwrite-strings

INCLUDE = -iquote src
ALL_CFLAGS = $(STD) $(INCLUDE) $(CPPFLAGS) $(CFLAGS) $(WARN)

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || \
		   echo unknown)

# shared by both programs
LIB_SOURCES = $(wildcard src/lib/*.c)
LIB_HEADERS = $(wildcard src/lib/*.h)

SOURCES = $(wildcard src/*.c) $(LIB_SOURCES)
HEADERS = $(filter-out %.skel.h,$(wildcard src/*.h)) $(LIB_HEADERS) \
	  $(addprefix src/bpf/,abi.h config.h event.h origin.h stats.h stats_list.h)
BPF_CFLAGS = -std=gnu23 -O2 -g -Wall -Wextra -target bpf -ffile-prefix-map=$(CURDIR)=.
BPF = data socket host lan proxy older unix unit query

all: bpfroute shadowsocks

bpfroute: $(SOURCES) $(HEADERS) src/bpfroute.skel.h src/not_ready.skel.h \
	  src/monitor.html
	$(CC) $(ALL_CFLAGS) -DVERSION='"$(VERSION)"' \
		-DSHADOWSOCKS='"$(PREFIX)/lib/bpfroute/shadowsocks"' \
		-fPIE $(SOURCES) -o $@ \
		$(LDFLAGS) -pie -lbpf -lsystemd

# separate program, started by bpfroute as other users
SS_SOURCES = $(wildcard src/ss/*.c) $(LIB_SOURCES)
SS_HEADERS = $(wildcard src/ss/*.h) src/bpf/origin.h $(LIB_HEADERS)

shadowsocks: $(SS_SOURCES) $(SS_HEADERS)
	$(CC) $(ALL_CFLAGS) -DVERSION='"$(VERSION)"' \
		-fPIE $(SS_SOURCES) -o $@ $(LDFLAGS) -pie -lcrypto

src/bpfroute.skel.h: $(BPF:%=src/bpf/%.o)
	$(BPFTOOL) gen object src/bpfroute.o $^
	$(BPFTOOL) gen skeleton src/bpfroute.o name bpfroute_bpf > $@

src/not_ready.skel.h: src/bpf/not_ready.o
	$(BPFTOOL) gen object src/not_ready.o $^
	$(BPFTOOL) gen skeleton src/not_ready.o name not_ready_bpf > $@

# -g is required for BTF. The file names in it are made relative to the source
# directory. bpftool gen object removes the DWARF sections.
src/bpf/%.o: src/bpf/%.bpf.c $(wildcard src/bpf/*.h)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

UNIT = conf-check conf-fuzz domain-check table-check cache-check records-check message-check upstream-check \
       answers-check log-check sweep-check hosts-check ifname-check rule-check child-check handshake-check

# usage: make clean check SANITIZE=address,undefined
SANITIZE ?=
check: export UBSAN_OPTIONS = halt_on_error=1

check: $(UNIT:%=test/unit/%) shadowsocks test/ss/unit
	test/unit/conf.sh test/unit/conf-check
	test/unit/ifname.sh test/unit/conf-check
	test/unit/conf-fuzz $(CURDIR)/test/unit/conf 5000
	test/unit/domain-check
	test/unit/ifname-check
	test/unit/rule-check
	test/unit/table-check 1
	test/unit/cache-check
	test/unit/records-check
	test/unit/message-check
	test/unit/upstream-check
	test/unit/answers-check
	test/unit/log-check
	test/unit/sweep-check
	test/unit/child-check
	test/unit/hosts-check
	test/unit/handshake-check
	test/ss/unit
	test/ss/conf.sh ./shadowsocks

CONF = $(addprefix src/,conf.c parse.c lex.c value.c rule.c domain.c address.c)
test/unit/conf-check test/unit/conf-fuzz test/unit/domain-check test/unit/ifname-check test/unit/rule-check: $(CONF) test/unit/users.c src/lib/log.c
test/unit/conf-fuzz test/unit/domain-check test/unit/ifname-check test/unit/rule-check: src/hosts.c
test/unit/hosts-check: src/hosts.c src/address.c
test/unit/table-check: src/table.c src/lib/log.c
test/unit/cache-check: src/cache.c src/message.c src/address.c
test/unit/message-check: src/message.c src/address.c
test/unit/upstream-check: src/address.c src/fault.c src/frame.c src/message.c src/publish.c src/stats.c \
			  src/lib/log.c src/lib/loop.c
test/unit/answers-check: src/address.c src/entry.c src/message.c src/publish.c \
			 src/records.c src/stats.c src/lib/evict.c \
			 src/lib/log.c
test/unit/upstream-check test/unit/answers-check: LDLIBS = -lbpf

# these include the source file they test
test/unit/records-check: INCLUDED = src/records.c
test/unit/upstream-check: INCLUDED = src/upstream.c
test/unit/answers-check: INCLUDED = src/answers.c
test/unit/log-check: INCLUDED = src/lib/log.c
test/unit/sweep-check: INCLUDED = src/sweep.c
test/unit/child-check: INCLUDED = src/child.c
test/unit/handshake-check: INCLUDED = src/handshake.c src/rawip.c
test/unit/records-check: src/records.c src/lib/evict.c
test/unit/upstream-check: src/upstream.c
test/unit/answers-check: src/answers.c
test/unit/log-check: src/lib/log.c
test/unit/sweep-check: src/sweep.c src/lib/evict.c src/address.c
test/unit/child-check: src/child.c
test/unit/handshake-check: src/handshake.c src/rawip.c src/address.c src/bpfroute.skel.h
test/unit/handshake-check: LDLIBS = -lbpf

$(UNIT:%=test/unit/%): %: %.c $(HEADERS)
	$(CC) $(ALL_CFLAGS) $(SANITIZE:%=-fsanitize=%) \
		$(filter-out $(INCLUDED),$(filter %.c,$^)) -o $@ $(LDLIBS)

SS_PARTS = $(filter-out $(addprefix src/ss/,main.c expect.c tcp.c udp.c where.c), \
	   $(SS_SOURCES))
SS_SAN = -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
	 -fno-sanitize-recover=undefined

test/ss/unit: test/ss/unit.c $(SS_PARTS) $(SS_HEADERS)
	$(CC) $(ALL_CFLAGS) $(SANITIZE:%=-fsanitize=%) \
		$< $(SS_PARTS) -o $@ $(LDFLAGS) -lcrypto

test/ss/confine: test/ss/confine.c src/ss/confine.c src/lib/sandbox.c src/lib/log.c $(SS_HEADERS)
	$(CC) $(ALL_CFLAGS) $(filter %.c,$^) -o $@ $(LDFLAGS)

test/ss/fuzz: test/ss/fuzz.c $(SS_PARTS) $(SS_HEADERS)
	$(CLANG) $(STD) $(INCLUDE) $(SS_SAN) -fsanitize=fuzzer $(WARN) $< $(SS_PARTS) -o $@ \
		-lcrypto

# built with sanitizers, reports leaks on SIGUSR1
shadowsocks-san: $(SS_SOURCES) test/ss/leak.c $(SS_HEADERS)
	$(CC) $(STD) $(INCLUDE) $(SS_SAN) $(WARN) -DSANITIZED \
		-DVERSION='"$(VERSION)"' $(SS_SOURCES) \
		test/ss/leak.c -o $@ -lcrypto

test/ss/origin.bpf.o: test/ss/origin.bpf.c src/bpf/origin.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

FUZZ_SECONDS ?= 60
fuzz-shadowsocks: test/ss/fuzz
	mkdir -p test/ss/corpus
	test/ss/fuzz -max_total_time=$(FUZZ_SECONDS) -max_len=2048 \
		-print_final_stats=1 test/ss/corpus

# requires root, python-cryptography and a dedicated virtual machine
check-shadowsocks: shadowsocks test/ss/origin.bpf.o test/ss/confine
	test/ss/confine
	test/ss/run.py

check-shadowsocks-san: shadowsocks-san test/ss/origin.bpf.o
	SHADOWSOCKS=$(CURDIR)/shadowsocks-san test/ss/run.py

# usage: make check-plan KERNEL_SOURCE=...
check-plan:
	test/plan.py $(KERNEL_SOURCE)

# Compilation database for clangd and clang-tidy. Includes the generated headers.
# Run again after adding a file.
COMMANDS = $(CLANG) $(ALL_CFLAGS) -DVERSION='"$(VERSION)"' \
	   -DSHADOWSOCKS='"$(PREFIX)/lib/bpfroute/shadowsocks"' -fsyntax-only

compile_commands.json: src/bpfroute.skel.h src/not_ready.skel.h \
		       test/bpf/race.skel.h
	$(COMMANDS) -MJ $@.1 $(filter-out %.bpf.c test/bpf/prog.c, \
		$(wildcard src/*.c src/*/*.c test/*/*.c))
	$(COMMANDS) -MJ $@.2 -Wno-missing-field-initializers test/bpf/prog.c
	$(CLANG) $(BPF_CFLAGS) -fsyntax-only -MJ $@.3 \
		$(wildcard src/bpf/*.bpf.c test/*/*.bpf.c)
	sed -e '1s/^/[/' -e '$$s/,$$/]/' $@.[123] > $@
	rm $@.[123]

# requires python3 and clangd
check-clangd: compile_commands.json
	test/clangd.py

# requires python3, clang, sparse, and linux-headers for checkpatch.pl
# usage: make check-style [KERNEL=build directory of the kernel]
check-style: compile_commands.json
	test/style/check.py $(KERNEL)

# requires python3 and chromium
check-page:
	test/page/check.py $(CHROMIUM)

# requires python3, and bash with bash-completion, zsh or fish
check-completion: bpfroute
	test/completion/check.py

# requires root
check-bpf: test/bpf/prog
	test/bpf/prog

test/bpf/race.skel.h: test/bpf/race.o
	$(BPFTOOL) gen skeleton $< name race_bpf > $@

test/bpf/race.o: test/bpf/race.bpf.c test/bpf/race.h $(wildcard src/bpf/*.h)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

test/bpf/prog: test/bpf/prog.c src/table.c src/entry.c src/publish.c \
	       src/stats.c \
	       src/bpfroute.skel.h src/not_ready.skel.h test/bpf/race.skel.h \
	       $(HEADERS)
	$(CC) $(ALL_CFLAGS) -Wno-missing-field-initializers \
		$(filter %.c,$^) -o $@ $(LDFLAGS) -lbpf

install: bpfroute shadowsocks
	install -Dm755 bpfroute $(DESTDIR)$(PREFIX)/bin/bpfroute
	install -Dm755 shadowsocks $(DESTDIR)$(PREFIX)/lib/bpfroute/shadowsocks
	install -Dm644 -t $(DESTDIR)$(PREFIX)/lib/systemd/system \
		systemd/bpfroute.service systemd/bpfroute-disconnect.service
	install -Dm644 systemd/bpfroute.sysusers \
		$(DESTDIR)$(PREFIX)/lib/sysusers.d/bpfroute.conf
	install -Dm644 systemd/bpfroute.tmpfiles \
		$(DESTDIR)$(PREFIX)/lib/tmpfiles.d/bpfroute.conf
	install -Dm644 shell-completion/bash/bpfroute \
		$(DESTDIR)$(PREFIX)/share/bash-completion/completions/bpfroute
	install -Dm644 shell-completion/zsh/_bpfroute \
		$(DESTDIR)$(PREFIX)/share/zsh/site-functions/_bpfroute
	install -Dm644 shell-completion/fish/bpfroute.fish \
		$(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d/bpfroute.fish
	test -e $(DESTDIR)/etc/bpfroute/bpfroute.conf || \
		install -Dm644 etc/bpfroute.conf \
			$(DESTDIR)/etc/bpfroute/bpfroute.conf
	test -n "$(DESTDIR)" || systemd-sysusers bpfroute.conf
	test -n "$(DESTDIR)" || systemd-tmpfiles --create bpfroute.conf

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/bpfroute \
	      $(DESTDIR)$(PREFIX)/lib/bpfroute/shadowsocks \
	      $(DESTDIR)$(PREFIX)/lib/systemd/system/bpfroute.service \
	      $(DESTDIR)$(PREFIX)/lib/systemd/system/bpfroute-disconnect.service \
	      $(DESTDIR)$(PREFIX)/lib/sysusers.d/bpfroute.conf \
	      $(DESTDIR)$(PREFIX)/lib/tmpfiles.d/bpfroute.conf \
	      $(DESTDIR)$(PREFIX)/share/bash-completion/completions/bpfroute \
	      $(DESTDIR)$(PREFIX)/share/zsh/site-functions/_bpfroute \
	      $(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d/bpfroute.fish

clean:
	rm -f compile_commands.json bpfroute shadowsocks shadowsocks-san test/ss/unit test/ss/fuzz \
	      test/ss/confine test/ss/origin.bpf.o \
	      src/*.skel.h src/*.o src/bpf/*.o test/bpf/prog test/bpf/*.o \
	      test/bpf/*.skel.h \
	      $(UNIT:%=test/unit/%)

.PHONY: all check compile_commands.json check-clangd check-style check-shadowsocks check-shadowsocks-san fuzz-shadowsocks check-plan check-page check-completion check-bpf install uninstall clean
