// Phase 3: first HID-BPF transformation - fixed-point scale, invert and
// clamp of X/Y fields, with every other report bit preserved.
//
// The program knows nothing about the descriptor: userspace (which has the IR)
// fills report_cfg. Interrupt context rules apply - bounded loops only, no
// sleeping, no hardware requests.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "takt/bpf_config.h"

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct takt_report_cfg);
} report_cfg SEC(".maps");

// Extract bit_size bits starting at bit_offset (little-endian bit order),
// sign-extended when the field is signed. size bounds the readable bytes.
static __always_inline __s64 field_extract(const __u8 *data, __u32 size,
					   const struct takt_field_cfg *f)
{
	__u32 value = 0;
	int i;

	for (i = 0; i < 32; i++) {
		__u32 bit, byte;

		if (i >= (int)f->bit_size)
			break;
		bit = f->bit_offset + i;
		byte = bit / 8;
		if (byte >= size)
			break;
		if (data[byte] & (1u << (bit % 8)))
			value |= 1u << i;
	}
	if (f->is_signed && f->bit_size > 0 && f->bit_size < 32 &&
	    (value & (1u << (f->bit_size - 1))))
		value |= ~((1u << f->bit_size) - 1);
	return (__s32)value;
}

// Read-modify-write: only this field's bits change, the rest of the report
// stays byte-identical.
static __always_inline void field_store(__u8 *data, __u32 size,
					const struct takt_field_cfg *f,
					__u32 value)
{
	int i;

	for (i = 0; i < 32; i++) {
		__u32 bit, byte;

		if (i >= (int)f->bit_size)
			break;
		bit = f->bit_offset + i;
		byte = bit / 8;
		if (byte >= size)
			break;
		if (value & (1u << i))
			data[byte] |= 1u << (bit % 8);
		else
			data[byte] &= ~(1u << (bit % 8));
	}
}

// Clamp to both the descriptor's logical range and what the bit width can
// represent - the spec asks for both.
static __always_inline __s64 field_clamp(__s64 v, const struct takt_field_cfg *f)
{
	__s64 lo, hi;

	if (f->is_signed) {
		if (f->bit_size >= 32) {
			lo = -2147483648LL;
			hi = 2147483647LL;
		} else {
			lo = -((__s64)1 << (f->bit_size - 1));
			hi = ((__s64)1 << (f->bit_size - 1)) - 1;
		}
	} else {
		lo = 0;
		hi = f->bit_size >= 32 ? 4294967295LL :
					((__s64)1 << f->bit_size) - 1;
	}
	if (lo < f->logical_min)
		lo = f->logical_min;
	if (hi > f->logical_max)
		hi = f->logical_max;
	if (lo > hi)		// nonsense config: leave the field alone
		return v;
	if (v < lo)
		v = lo;
	if (v > hi)
		v = hi;
	return v;
}

// BPF ISA has no signed division: divide the magnitudes, reapply the sign.
// Safe from overflow here because values are <= 32-bit fields times 32-bit
// scale factors. den must be > 0 (checked by the caller).
static __always_inline __s64 signed_div(__s64 v, unsigned int den)
{
	__u64 mag = v < 0 ? -(__u64)v : (__u64)v;
	__s64 q = (__s64)(mag / den);

	return v < 0 ? -q : q;
}

static __always_inline void apply_field(__u8 *data, __u32 size,
					const struct takt_field_cfg *f)
{
	__s64 v;

	if (f->scale_den == 0 || f->bit_size == 0 || f->bit_size > 32)
		return;
	v = field_extract(data, size, f);
	v = signed_div(v * f->scale_num, f->scale_den);
	if (f->invert)
		v = -v;
	v = field_clamp(v, f);
	field_store(data, size, f, (__u32)v);
}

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
		apply_field(data, 3, &cfg->x);
	if (cfg->y.bit_offset + cfg->y.bit_size <= size * 8)
		apply_field(data, 3, &cfg->y);

	return hid_ctx->size;
}

_Static_assert(__builtin_offsetof(struct hid_bpf_ops, hid_id) == 0,
	       "hid_id must stay the first member of struct hid_bpf_ops");

SEC(".struct_ops.link")
struct hid_bpf_ops hid_ops = {
	.hid_device_event = (void *)transform_event,
};
