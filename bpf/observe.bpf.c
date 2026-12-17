// Phase 0 PoC: count HID reports without touching them.
// Proves attach/observe/detach on a UHID device before any real transform exists.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} report_count SEC(".maps");

SEC("struct_ops/hid_device_event")
int BPF_PROG(observe_event, struct hid_bpf_ctx *hid_ctx, enum hid_report_type type,
	     __u64 ts)
{
	__u32 key = 0;
	__u64 *count = bpf_map_lookup_elem(&report_count, &key);

	if (count)
		__sync_fetch_and_add(count, 1);

	// pass the report through unchanged
	return hid_ctx->size;
}

// hid_id is the first member, so userspace writes it at offset 0 of the
// struct_ops map's initial value (see src/uhid_poc.c).
_Static_assert(__builtin_offsetof(struct hid_bpf_ops, hid_id) == 0,
	       "hid_id must stay the first member of struct hid_bpf_ops");

SEC(".struct_ops.link")
struct hid_bpf_ops hid_ops = {
	.hid_device_event = (void *)observe_event,
};
