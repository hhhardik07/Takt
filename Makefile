# Phase 0 PoC build: minimal HID-BPF program + UHID loader.
# vmlinux.h is generated from the running kernel's BTF and never committed.

CLANG ?= clang
CC    ?= gcc

VMLINUX_H := vmlinux.h
BPF_OBJS  := observe.bpf.o mouse_transform.bpf.o
SKELS     := observe.skel.h mouse_transform.skel.h
TARGET    := uhid_poc
TAKT      := takt
TEST      := tests/test_hid
DESC_TEST := tests/test_descriptor
TR_MATH_TEST := tests/test_transform_math
LAYOUT_TEST  := tests/test_layout
HW_TEST      := tests/test_hw

all: $(TAKT) $(TARGET)

$(TAKT): src/cli.c src/hid.c src/descriptor.c src/daemon.c src/transform.c src/layout.c src/hw.c \
 include/takt/hid.h include/takt/descriptor.h include/takt/ipc.h include/takt/hw.h \
 include/takt/transform.h include/takt/bpf_config.h include/takt/layout.h $(SKELS)
	$(CC) -g -O2 -Iinclude -I. -o $@ src/cli.c src/hid.c src/descriptor.c src/daemon.c src/transform.c src/layout.c src/hw.c -ludev -lbpf -lelf -lz

$(TEST): tests/test_hid.c src/hid.c include/takt/hid.h
	$(CC) -g -O2 -Iinclude -o $@ tests/test_hid.c src/hid.c

$(DESC_TEST): tests/test_descriptor.c src/descriptor.c include/takt/descriptor.h
	$(CC) -g -O2 -Iinclude -o $@ tests/test_descriptor.c src/descriptor.c

$(TR_MATH_TEST): tests/test_transform_math.c include/takt/transform_math.h include/takt/bpf_config.h
	$(CC) -g -O2 -Iinclude -o $@ tests/test_transform_math.c

$(LAYOUT_TEST): tests/test_layout.c src/layout.c src/descriptor.c include/takt/layout.h include/takt/descriptor.h include/takt/bpf_config.h
	$(CC) -g -O2 -Iinclude -o $@ tests/test_layout.c src/layout.c src/descriptor.c

$(HW_TEST): tests/test_hw.c src/hw.c include/takt/hw.h
	$(CC) -g -O2 -Iinclude -o $@ tests/test_hw.c src/hw.c

test: $(TEST) $(DESC_TEST) $(TR_MATH_TEST) $(LAYOUT_TEST) $(HW_TEST)
	./$(TEST)
	./$(DESC_TEST)
	./$(TR_MATH_TEST)
	./$(LAYOUT_TEST)
	./$(HW_TEST)

# Sanitizer run of every suite - catches memory bugs the plain build hides.
ASAN_FLAGS := -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer
ASAN_OUT   := $${TMPDIR:-/tmp}

test-asan:
	$(CC) $(ASAN_FLAGS) -Iinclude -o $(ASAN_OUT)/takt_asan_hid tests/test_hid.c src/hid.c && $(ASAN_OUT)/takt_asan_hid
	$(CC) $(ASAN_FLAGS) -Iinclude -o $(ASAN_OUT)/takt_asan_desc tests/test_descriptor.c src/descriptor.c && $(ASAN_OUT)/takt_asan_desc
	$(CC) $(ASAN_FLAGS) -Iinclude -o $(ASAN_OUT)/takt_asan_math tests/test_transform_math.c && $(ASAN_OUT)/takt_asan_math

$(VMLINUX_H):
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

%.bpf.o: bpf/%.bpf.c $(VMLINUX_H) include/takt/bpf_config.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -Iinclude -c $< -o $@

%.skel.h: %.bpf.o
	bpftool gen skeleton $< > $@

$(TARGET): src/uhid_poc.c src/transform.c $(SKELS) include/takt/bpf_config.h include/takt/transform.h
	$(CC) -g -O2 -I. -Iinclude -o $@ src/uhid_poc.c src/transform.c -lbpf -lelf -lz

clean:
	rm -f $(VMLINUX_H) $(BPF_OBJS) $(SKELS) $(TARGET) $(TAKT) $(TEST) $(DESC_TEST) $(TR_MATH_TEST)

.PHONY: all clean test test-asan
