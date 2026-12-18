#ifndef TAKT_TRANSFORM_MATH_H
#define TAKT_TRANSFORM_MATH_H

// Pure math for the HID-BPF transform: bit extraction, fixed-point scaling,
// clamping. Compiled both as BPF C (no libc) and as userspace C for unit
// tests - keep it free of kernel and libc headers, plain C types only.

#include "takt/bpf_config.h"

#define TAKT_MAX_FIELD_BITS 32

// Extract bit_size bits starting at bit_offset (little-endian bit order),
// sign-extended when the field is signed, zero-extended otherwise. size
// bounds the readable bytes.
static inline long long takt_field_extract(const unsigned char *data,
					   unsigned int size,
					   const struct takt_field_cfg *f)
{
	unsigned int value = 0;
	int i;

	for (i = 0; i < TAKT_MAX_FIELD_BITS; i++) {
		unsigned int bit, byte;

		if (i >= (int)f->bit_size)
			break;
		bit = f->bit_offset + i;
		byte = bit / 8;
		if (byte >= size)
			break;
		if (data[byte] & (1u << (bit % 8)))
			value |= 1u << i;
	}
	if (!f->is_signed)
		return value;	// zero-extend
	if (f->bit_size > 0 && f->bit_size < 32 &&
	    (value & (1u << (f->bit_size - 1))))
		value |= ~((1u << f->bit_size) - 1);
	return (int)value;	// sign-extend 32 -> 64
}

// Read-modify-write: only this field's bits change, the rest of the report
// stays byte-identical.
static inline void takt_field_store(unsigned char *data, unsigned int size,
				    const struct takt_field_cfg *f,
				    unsigned int value)
{
	int i;

	for (i = 0; i < TAKT_MAX_FIELD_BITS; i++) {
		unsigned int bit, byte;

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
// represent.
static inline long long takt_field_clamp(long long v,
					 const struct takt_field_cfg *f)
{
	long long lo, hi;

	if (f->is_signed) {
		if (f->bit_size >= 32) {
			lo = -2147483648LL;
			hi = 2147483647LL;
		} else {
			lo = -((long long)1 << (f->bit_size - 1));
			hi = ((long long)1 << (f->bit_size - 1)) - 1;
		}
	} else {
		lo = 0;
		hi = f->bit_size >= 32 ? 4294967295LL :
					((long long)1 << f->bit_size) - 1;
	}
	if (lo < f->logical_min)
		lo = f->logical_min;
	if (hi > f->logical_max)
		hi = f->logical_max;
	if (lo > hi)		// nonsense config: leave the value alone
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
static inline long long takt_signed_div(long long v, unsigned int den)
{
	unsigned long long mag = v < 0 ? -(unsigned long long)v : (unsigned long long)v;
	long long q = (long long)(mag / den);

	return v < 0 ? -q : q;
}

// Removes a dead zone around the axis centre and rescales the rest, so the
// axis still reaches full range outside it. dead_zone <= 0 disables the step.
// Centre is 0 for relative axes, the logical midpoint for absolute ones.
static inline long long takt_field_dead_zone(long long v,
					     const struct takt_field_cfg *f)
{
	long long center, half, d, span;
	unsigned long long ud, uhalf, uspan;

	if (f->dead_zone <= 0)
		return v;
	center = f->relative ? 0 :
		 ((long long)f->logical_min + f->logical_max) / 2;
	half = f->logical_max - center;
	if (half <= 0)
		return v;
	d = v - center;
	if (d < 0)
		d = -d;
	if (d <= f->dead_zone)
		return center;
	span = half - f->dead_zone;
	if (span <= 0)
		return v > center ? f->logical_max : f->logical_min;
	// all terms are positive here: unsigned division keeps BPF happy
	ud = (unsigned long long)(d - f->dead_zone);
	uhalf = (unsigned long long)half;
	uspan = (unsigned long long)span;
	return v > center ? center + (long long)(ud * uhalf / uspan)
			  : center - (long long)(ud * uhalf / uspan);
}

// Full per-field transform:
// extract -> scale -> invert -> dead zone -> clamp -> store.
static inline void takt_apply_field(unsigned char *data, unsigned int size,
				    const struct takt_field_cfg *f)
{
	long long v;

	// the config map is a trust boundary: reject nonsense divisors
	if (f->scale_den <= 0 || f->bit_size == 0 ||
	    f->bit_size > TAKT_MAX_FIELD_BITS)
		return;
	v = takt_field_extract(data, size, f);
	v = takt_signed_div(v * f->scale_num, f->scale_den);
	if (f->invert)
		v = -v;
	v = takt_field_dead_zone(v, f);
	v = takt_field_clamp(v, f);
	takt_field_store(data, size, f, (unsigned int)v);
}

#endif
