# SPDX-License-Identifier: GPL-2.0-or-later
# The program of the module: make -C android/resolver ARCH=aarch64 NDK=...
# It is in target/$(ARCH)-linux-android/release/resolve then.
ARCH ?= aarch64
API ?= 37
NDK ?= $(error NDK is where the Android NDK is)

TARGET = $(ARCH)-linux-android
UPPER = $(shell echo $(TARGET) | tr a-z- A-Z_)
LOWER = $(subst -,_,$(TARGET))
BIN = $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin
CLANG = $(BIN)/$(TARGET)$(API)-clang

all:
	CARGO_TARGET_$(UPPER)_LINKER=$(CLANG) CC_$(LOWER)=$(CLANG) \
		AR_$(LOWER)=$(BIN)/llvm-ar \
		cargo build --release --quiet --locked --bin resolve \
		--target $(TARGET)

.PHONY: all
