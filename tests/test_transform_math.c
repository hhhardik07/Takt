// Unit tests for the pure transform math (shared by the BPF program).
#include <stdio.h>
#include <string.h>

#include "takt/transform_math.h"

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

static struct takt_field_cfg field(unsigned int offset, unsigned int bits,
				   int lmin, int lmax, int num, int den,
				   int is_signed)
{
	struct takt_field_cfg f = {
		.bit_offset = offset,
		.bit_size = bits,
		.logical_min = lmin,
		.logical_max = lmax,
		.scale_num = num,
		.scale_den = den,
		.is_signed = is_signed,
	};

	return f;
}

static void test_extract(void)
{
	const unsigned char data[] = { 0x34, 0x12 };
	struct takt_field_cfg f;

	f = field(0, 8, 0, 255, 1, 1, 0);
	CHECK(takt_field_extract(data, 2, &f) == 0x34);
	f = field(8, 8, 0, 255, 1, 1, 0);
	CHECK(takt_field_extract(data, 2, &f) == 0x12);
	f = field(4, 8, 0, 255, 1, 1, 0);	// straddles both bytes
	CHECK(takt_field_extract(data, 2, &f) == 0x23);
}

static void test_extract_signedness(void)
{
	const unsigned char minus_one[] = { 0xFF };
	const unsigned char top_bit[] = { 0x00, 0x00, 0x00, 0x80 };
	struct takt_field_cfg f;

	f = field(0, 8, -128, 127, 1, 1, 1);
	CHECK(takt_field_extract(minus_one, 1, &f) == -1);
	f = field(0, 8, 0, 255, 1, 1, 0);
	CHECK(takt_field_extract(minus_one, 1, &f) == 255);

	// 32-bit unsigned with the top bit set must not come back negative
	f = field(0, 32, 0, 0, 1, 1, 0);
	CHECK(takt_field_extract(top_bit, 4, &f) == 2147483648LL);
	// same bits as signed
	f = field(0, 32, -2147483648LL, 2147483647LL, 1, 1, 1);
	CHECK(takt_field_extract(top_bit, 4, &f) == -2147483648LL);
}

static void test_clamp(void)
{
	struct takt_field_cfg f;

	f = field(0, 8, -127, 127, 1, 1, 1);
	CHECK(takt_field_clamp(400, &f) == 127);
	CHECK(takt_field_clamp(-400, &f) == -127);
	CHECK(takt_field_clamp(5, &f) == 5);
	// representable range wins over a wider logical range
	f = field(0, 8, -1000, 1000, 1, 1, 1);
	CHECK(takt_field_clamp(200, &f) == 127);
	CHECK(takt_field_clamp(-200, &f) == -128);
	// unsigned can't go negative
	f = field(0, 8, 0, 255, 1, 1, 0);
	CHECK(takt_field_clamp(-5, &f) == 0);
}

static void test_signed_div(void)
{
	CHECK(takt_signed_div(-10, 2) == -5);
	CHECK(takt_signed_div(10, 2) == 5);
	CHECK(takt_signed_div(-3, 2) == -1);	// truncates toward zero
	CHECK(takt_signed_div(0, 5) == 0);
}

static void test_store_preserves_neighbors(void)
{
	unsigned char data[] = { 0x0F, 0xF0 };
	struct takt_field_cfg f;

	f = field(4, 4, 0, 15, 1, 1, 0);
	takt_field_store(data, 2, &f, 0xA);
	CHECK(data[0] == 0xAF);	// high nibble written, low nibble kept
	CHECK(data[1] == 0xF0);	// other byte untouched
}

static void test_round_trip(void)
{
	unsigned char data[] = { 0x00, 0x00, 0x00 };
	struct takt_field_cfg f;
	int v;

	f = field(5, 11, -1024, 1023, 1, 1, 1);
	for (v = -1024; v <= 1023; v += 37) {
		takt_field_store(data, 3, &f, (unsigned int)v);
		CHECK(takt_field_extract(data, 3, &f) == v);
	}
}

static void test_apply_field(void)
{
	unsigned char data[] = { 0x00, 0x0A, 0x00 };	// x = 10
	struct takt_field_cfg f;

	f = field(8, 8, -127, 127, 2, 1, 1);
	takt_apply_field(data, 3, &f);
	CHECK(data[1] == 20);

	// invert
	data[1] = 10;
	f.invert = 1;
	f.scale_num = 1;
	takt_apply_field(data, 3, &f);
	CHECK((signed char)data[1] == -10);

	// a nonsense divisor leaves the report untouched
	data[1] = 10;
	f.invert = 0;
	f.scale_den = -1;	// the trust-boundary case
	takt_apply_field(data, 3, &f);
	CHECK(data[1] == 10);
	f.scale_den = 0;
	takt_apply_field(data, 3, &f);
	CHECK(data[1] == 10);
}

static void test_dead_zone(void)
{
	struct takt_field_cfg f;

	// relative axis: centre 0, dead zone 5, rescaled outside
	f = field(0, 8, -127, 127, 1, 1, 1);
	f.relative = 1;
	f.dead_zone = 5;
	CHECK(takt_field_dead_zone(3, &f) == 0);
	CHECK(takt_field_dead_zone(-3, &f) == 0);
	CHECK(takt_field_dead_zone(5, &f) == 0);
	CHECK(takt_field_dead_zone(10, &f) == 5);	// (10-5)*127/122
	CHECK(takt_field_dead_zone(-10, &f) == -5);
	CHECK(takt_field_dead_zone(127, &f) == 127);	// full deflection kept

	// absolute axis: centre is the logical midpoint
	f = field(0, 8, 0, 255, 1, 1, 0);
	f.relative = 0;
	f.dead_zone = 10;
	CHECK(takt_field_dead_zone(127, &f) == 127);	// centre
	CHECK(takt_field_dead_zone(130, &f) == 127);	// inside zone
	CHECK(takt_field_dead_zone(149, &f) == 140);	// 127 + 12*128/118

	// a dead zone wider than the half range pins to the centre
	f.dead_zone = 200;
	CHECK(takt_field_dead_zone(200, &f) == 127);

	// disabled by default
	f.dead_zone = 0;
	CHECK(takt_field_dead_zone(3, &f) == 3);
}

int main(void)
{
	test_extract();
	test_extract_signedness();
	test_clamp();
	test_signed_div();
	test_store_preserves_neighbors();
	test_round_trip();
	test_apply_field();
	test_dead_zone();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all checks passed\n");
	return 0;
}
