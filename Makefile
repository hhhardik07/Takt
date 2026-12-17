# Phase 0 PoC build: minimal HID-BPF program + UHID loader.
# vmlinux.h is generated from the running kernel's BTF and never committed.

CLANG ?= clang
CC    ?= gcc

VMLINUX_H := vmlinux.h
BPF_OBJ   := observe.bpf.o
SKEL      := observe.skel.h
TARGET    := uhid_poc
TAKT      := takt
TEST      := tests/test_hid

all: $(TAKT) $(TARGET)

$(TAKT): src/cli.c src/hid.c include/takt/hid.h
	$(CC) -g -O2 -Iinclude -o $@ src/cli.c src/hid.c -ludev

$(TEST): tests/test_hid.c src/hid.c include/takt/hid.h
	$(CC) -g -O2 -Iinclude -o $@ tests/test_hid.c src/hid.c

test: $(TEST)
	./$(TEST)

$(VMLINUX_H):
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BPF_OBJ): bpf/observe.bpf.c $(VMLINUX_H)
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c $< -o $@

$(SKEL): $(BPF_OBJ)
	bpftool gen skeleton $< > $@

$(TARGET): src/uhid_poc.c $(SKEL)
	$(CC) -g -O2 -I. -o $@ $< -lbpf -lelf -lz

clean:
	rm -f $(VMLINUX_H) $(BPF_OBJ) $(SKEL) $(TARGET) $(TAKT) $(TEST)

.PHONY: all clean test
