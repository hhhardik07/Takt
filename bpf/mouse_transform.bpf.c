// Phase 3: first HID-BPF transformation - fixed-point scale, invert and
// clamp of X/Y fields, with every other report bit preserved.
//
// The program knows nothing about the descriptor: userspace (which has the IR)
// fills report_cfg. Interrupt context rules apply - bounded loops only, no
// sleeping, no hardware requests.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "takt/transform_math.h"

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct takt_report_cfg);
} report_cfg SEC(".maps");

// Extract bit_size bits starting at bit_offset (little-endian bit order),
// sign-extended when the field is signed. size bounds the readable bytes.
// Read-modify-write: only this field's bits change, the rest of the report
// stays byte-identical.
// Clamp to both the descriptor's logical range and what the bit width can
// represent - the spec asks for both.
// BPF ISA has no signed division: divide the magnitudes, reapply the sign.
// The pure math all lives in takt/transform_math.h so userspace can unit-test
// it: field_extract / field_store / field_clamp / signed_div / apply_field.
SEC("struct_ops/hid_device_event")
int BPF_PROG(transform_event, struct hid_bpf_ctx *hid_ctx,
	     enum hid_report_type type, __u64 ts)
{
	__u32 key = 0, size;
	struct takt_report_cfg *cfg;
	__u8 *data;

	if (type != HID_INPUT_REPORT)
		return hid_ctx->size;

	// hid_bpf_get_data needs a constant size and a jump table would lose that
	// constant in the verifier, so pin one supported report size for now.
	// shortcut: 3-byte mouse reports only; add a branch per size when a real
	// device needs another.
	if (hid_ctx->size != 3)
		return hid_ctx->size;
	data = hid_bpf_get_data(hid_ctx, 0, 3);
	if (!data)
		return hid_ctx->size;

	cfg = bpf_map_lookup_elem(&report_cfg, &key);
	if (!cfg || !cfg->supported || cfg->payload_size == 0)
		return hid_ctx->size;
	// after the pin above this proves payload_size <= 3 to the verifier
	if (cfg->payload_size > hid_ctx->size)
		return hid_ctx->size;

	size = cfg->payload_size;
	// The map is a trust boundary: userspace validates, the program re-checks.
	// The payload check is policy; the memory bound below is the pinned
	// constant, which is all the verifier can prove.
	if (cfg->x.bit_offset + cfg->x.bit_size <= size * 8)
		takt_apply_field(data, 3, &cfg->x);
	if (cfg->y.bit_offset + cfg->y.bit_size <= size * 8)
		takt_apply_field(data, 3, &cfg->y);

	return hid_ctx->size;
}

_Static_assert(__builtin_offsetof(struct hid_bpf_ops, hid_id) == 0,
	       "hid_id must stay the first member of struct hid_bpf_ops");

SEC(".struct_ops.link")
struct hid_bpf_ops hid_ops = {
	.hid_device_event = (void *)transform_event,
};
