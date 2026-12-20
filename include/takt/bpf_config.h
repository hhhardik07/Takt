#ifndef TAKT_BPF_CONFIG_H
#define TAKT_BPF_CONFIG_H

// ABI between userspace and the HID-BPF transform. The BPF program reads this
// layout directly, so keep it POD and append-only. Plain C types are used
// because this header compiles both as BPF C (no libc) and as userspace C;
// int is 32-bit on every supported target.

struct takt_field_cfg {
	unsigned int bit_offset;
	unsigned int bit_size;		// 1..32
	int logical_min;
	int logical_max;
	int scale_num;
	int scale_den;			// 0 = invalid, leave field untouched
	unsigned char is_signed;
	unsigned char invert;
	unsigned char relative;
	unsigned char pad[1];
	int dead_zone;			// 0 = disabled; applied around the axis centre
};

struct takt_report_cfg {
	unsigned int supported;		// 0 = pass-through, never guess
	unsigned int payload_size;	// bytes the program may touch
	struct takt_field_cfg x;
	struct takt_field_cfg y;
	// Report ID of the report being transformed. 0 means the report is
	// unnumbered. For a numbered report the hook checks data[0] against
	// this before touching anything, so sibling reports on the same device
	// are never rewritten.
	unsigned int report_id;
};

#endif
