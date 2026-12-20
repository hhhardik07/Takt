// Unit tests for takt_layout_from_descriptor: supported mouse layout is
// derived, and every unsupported shape is rejected with a reason.
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "takt/descriptor.h"
#include "takt/layout.h"

static int failures;

#define CHECK(cond)                                                      \
	do {                                                             \
		if (!(cond)) {                                           \
			fprintf(stderr, "%s:%d: CHECK failed: %s\n",     \
				__FILE__, __LINE__, #cond);              \
			failures++;                                      \
		}                                                        \
	} while (0)

// 3-byte mouse: 3 buttons + 5 padding, then X and Y (8-bit, relative).
static const unsigned char mouse_desc[] = {
	0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00,
	0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
	0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
	0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81,
	0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0xC0, 0xC0,
};

// Same mouse, but the input report carries Report ID 1 (3-byte payload ->
// 4 bytes on the wire, which the hook has no branch for yet).
static const unsigned char numbered_desc[] = {
	0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x01, 0x09, 0x01,
	0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00,
	0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01,
	0x75, 0x05, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31,
	0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
	0xC0, 0xC0,
};

// Report ID 2, 8 buttons + 12-bit X/Y + 8-bit wheel + 8-bit AC pan =
// 48 payload bits = 6 bytes -> 7 bytes on the wire. Mirrors a real 2.4G
// mouse receiver's report 2 exactly.
static const unsigned char numbered_six_desc[] = {
	0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x09, 0x01,
	0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x08, 0x15, 0x00,
	0x25, 0x01, 0x95, 0x08, 0x75, 0x01, 0x81, 0x02, 0x05, 0x01,
	0x09, 0x30, 0x09, 0x31, 0x16, 0x01, 0xF8, 0x26, 0xFF, 0x07,
	0x75, 0x0C, 0x95, 0x02, 0x81, 0x06, 0x09, 0x38, 0x15, 0x81,
	0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0x05, 0x0C,
	0x0A, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06, 0xC0, 0xC0,
};

// Buttons + X + Y + wheel = 32 bits, a 4-byte report the hook cannot handle.
static const unsigned char four_byte_desc[] = {
	0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00,
	0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
	0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
	0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81,
	0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0x09, 0x38,
	0x95, 0x01, 0x75, 0x08, 0x81, 0x06, 0xC0, 0xC0,
};

// Three buttons only: no X or Y anywhere.
static const unsigned char buttons_desc[] = {
	0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
	0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
	0x81, 0x03,
};

static void test_mouse_supported(void)
{
	struct takt_descriptor d;
	struct takt_report_cfg cfg;
	const char *reason = NULL;

	CHECK(takt_descriptor_parse(mouse_desc, sizeof(mouse_desc), &d) == 0);
	CHECK(takt_layout_from_descriptor(&d, &cfg, &reason) == 0);
	CHECK(cfg.supported == 0);	// layout only; CONFIG enables the report
	CHECK(cfg.payload_size == 3);
	CHECK(cfg.x.bit_offset == 8 && cfg.x.bit_size == 8);
	CHECK(cfg.y.bit_offset == 16 && cfg.y.bit_size == 8);
	CHECK(cfg.x.is_signed && cfg.x.relative);
	CHECK(cfg.x.logical_min == -127 && cfg.x.logical_max == 127);
	CHECK(cfg.x.scale_den == 0);	// untouched until CONFIG sets a scale
	takt_descriptor_free(&d);
}

static void expect_reject(const unsigned char *desc, size_t len,
			  const char *want)
{
	struct takt_descriptor d;
	struct takt_report_cfg cfg;
	const char *reason = NULL;

	CHECK(takt_descriptor_parse(desc, len, &d) == 0);
	CHECK(takt_layout_from_descriptor(&d, &cfg, &reason) == -ENOTSUP);
	CHECK(reason && strcmp(reason, want) == 0);
	CHECK(cfg.supported == 0 && cfg.payload_size == 0);
	takt_descriptor_free(&d);
}

static void test_numbered_supported(void)
{
	struct takt_descriptor d;
	struct takt_report_cfg cfg;
	const char *reason = NULL;

	CHECK(takt_descriptor_parse(numbered_six_desc,
				     sizeof(numbered_six_desc), &d) == 0);
	CHECK(takt_layout_from_descriptor(&d, &cfg, &reason) == 0);
	CHECK(cfg.report_id == 2);
	CHECK(cfg.payload_size == 7);	// 6-byte payload + 1 report-ID byte
	// payload offsets are 8 and 20 bits; +8 for the report-ID byte
	CHECK(cfg.x.bit_offset == 16 && cfg.x.bit_size == 12);
	CHECK(cfg.y.bit_offset == 28 && cfg.y.bit_size == 12);
	CHECK(cfg.x.is_signed && cfg.x.relative);
	CHECK(cfg.x.logical_min == -2047 && cfg.x.logical_max == 2047);
	takt_descriptor_free(&d);
}

int main(void)
{
	test_mouse_supported();
	test_numbered_supported();
	expect_reject(numbered_desc, sizeof(numbered_desc),
		      "report is not 3, 6 or 7 bytes");
	expect_reject(four_byte_desc, sizeof(four_byte_desc),
		      "report is not 3, 6 or 7 bytes");
	expect_reject(buttons_desc, sizeof(buttons_desc),
		      "no input report with X and Y");

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all checks passed\n");
	return 0;
}
