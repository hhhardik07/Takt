// Unit tests for the Hardware Controller's pure logic: the device registry
// and the TrueMove Core DPI encoding table. Transport is exercised only
// against real hardware, so it is not unit-tested here.
#include <stdio.h>

#include "takt/hw.h"

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++;						\
	}								\
} while (0)

static void test_lookup(void)
{
	const struct takt_hw_device *d;

	d = takt_hw_lookup(0x1ea7, 0x0066);
	CHECK(d != NULL);
	CHECK(d && (d->caps & TAKT_HW_BATTERY));

	d = takt_hw_lookup(0x1038, 0x1836);
	CHECK(d != NULL);
	CHECK(d && (d->caps & TAKT_HW_DPI));
	CHECK(d && (d->caps & TAKT_HW_POLLING));

	CHECK(takt_hw_lookup(0xdead, 0xbeef) == NULL);
}

static void test_encode_dpi(void)
{
	// Spot checks against rivalcfg truemove_core.py choices.
	CHECK(takt_hw_encode_dpi(200) == 0x04);
	CHECK(takt_hw_encode_dpi(800) == 0x12);
	CHECK(takt_hw_encode_dpi(1000) == 0x16);
	CHECK(takt_hw_encode_dpi(1600) == 0x24);
	CHECK(takt_hw_encode_dpi(8500) == 0xC5);

	// Not a TrueMove Core step: rejected, not guessed.
	CHECK(takt_hw_encode_dpi(137) == -1);
	CHECK(takt_hw_encode_dpi(0) == -1);
}

int main(void)
{
	test_lookup();
	test_encode_dpi();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all checks passed\n");
	return 0;
}
