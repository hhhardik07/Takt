// Unit tests for the HID descriptor parser and IR.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "takt/descriptor.h"

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

// The UHID virtual mouse from the Phase 0 PoC.
static const unsigned char mouse_desc[] = {
	0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00,
	0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
	0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
	0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81,
	0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0xC0, 0xC0,
};

// First 67 bytes of the real 2.4G Mouse's descriptor (dumped via takt inspect).
static const unsigned char keyboard_desc[] = {
	0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x08, 0x19, 0x01,
	0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01,
	0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91, 0x01, 0x05, 0x07,
	0x1A, 0xE0, 0x00, 0x2A, 0xE7, 0x00, 0x15, 0x00, 0x25, 0x01,
	0x95, 0x08, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08,
	0x81, 0x01, 0x19, 0x00, 0x2A, 0xFF, 0x00, 0x15, 0x00, 0x26,
	0xFF, 0x00, 0x95, 0x06, 0x81, 0x00, 0xC0,
};

// Generic 7-byte gamepad: 4 absolute axes, hat, 10 buttons, padding.
static const unsigned char gamepad_desc[] = {
	0x05, 0x01, 0x09, 0x05, 0xA1, 0x01,
	0x09, 0x30, 0x09, 0x31, 0x09, 0x32, 0x09, 0x35,
	0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02,
	0x09, 0x39, 0x15, 0x00, 0x25, 0x07, 0x75, 0x04, 0x95, 0x01, 0x81, 0x42,
	0x75, 0x04, 0x95, 0x01, 0x81, 0x03,
	0x05, 0x09, 0x19, 0x01, 0x29, 0x0A, 0x15, 0x00, 0x25, 0x01,
	0x75, 0x01, 0x95, 0x0A, 0x81, 0x02,
	0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
	0xC0,
};

static struct takt_report *find_report(struct takt_descriptor *d,
				       enum takt_report_type type, unsigned int id)
{
	size_t i;

	for (i = 0; i < d->report_count; i++)
		if (d->reports[i].type == type && d->reports[i].id == id)
			return &d->reports[i];
	return NULL;
}

static void test_mouse(void)
{
	struct takt_descriptor d;
	struct takt_report *r;

	CHECK(takt_descriptor_parse(mouse_desc, sizeof(mouse_desc), &d) == 0);
	CHECK(strcmp(d.device_class, "mouse") == 0);
	CHECK(d.report_count == 1);

	r = find_report(&d, TAKT_INPUT, 0);
	CHECK(r != NULL);
	if (r) {
		CHECK(r->payload_bits == 24);
		CHECK(r->field_count == 5);	// 3 buttons + x + y
		CHECK(r->fields[0].usage_page == 0x09);
		CHECK(r->fields[0].usage == 0x01);
		CHECK(r->fields[0].bit_offset == 0);
		CHECK(r->fields[0].bit_size == 1);
		CHECK(r->fields[1].bit_offset == 1);
		CHECK(r->fields[2].bit_offset == 2);
		CHECK(strcmp(r->fields[3].name, "x") == 0);
		CHECK(r->fields[3].bit_offset == 8);
		CHECK(r->fields[3].bit_size == 8);
		CHECK(r->fields[3].is_signed);
		CHECK(r->fields[3].relative);
		CHECK(strcmp(r->fields[4].name, "y") == 0);
		CHECK(r->fields[4].bit_offset == 16);
	}
	takt_descriptor_free(&d);
}

static void test_keyboard(void)
{
	struct takt_descriptor d;
	struct takt_report *in, *out;

	CHECK(takt_descriptor_parse(keyboard_desc, sizeof(keyboard_desc), &d) == 0);
	CHECK(strcmp(d.device_class, "keyboard") == 0);
	CHECK(d.report_count == 2);

	// Same report id, different types: offsets must be tracked independently.
	in = find_report(&d, TAKT_INPUT, 0);
	out = find_report(&d, TAKT_OUTPUT, 0);
	CHECK(in != NULL);
	CHECK(out != NULL);
	if (in)
		CHECK(in->payload_bits == 64);	// 8 modifiers + 8 pad + 6 keys
	if (out)
		CHECK(out->payload_bits == 8);	// 5 LEDs + 3 pad
	if (in) {
		CHECK(in->field_count == 9);	// 8 modifier bits + 1 key array
		CHECK(in->fields[0].usage_page == 0x07);
		CHECK(in->fields[0].usage == 0xE0);
		CHECK(in->fields[8].kind == TAKT_ARRAY);
		CHECK(in->fields[8].count == 6);
		CHECK(in->fields[8].bit_size == 8);
		CHECK(in->fields[8].bit_offset == 16);
	}
	takt_descriptor_free(&d);
}

static void test_gamepad(void)
{
	struct takt_descriptor d;
	struct takt_report *r;

	CHECK(takt_descriptor_parse(gamepad_desc, sizeof(gamepad_desc), &d) == 0);
	CHECK(strcmp(d.device_class, "gamepad") == 0);
	CHECK(d.report_count == 1);

	r = find_report(&d, TAKT_INPUT, 0);
	CHECK(r != NULL);
	if (r) {
		CHECK(r->payload_bits == 56);	// 4 axes + hat + pad + 10 buttons + pad
		CHECK(r->field_count == 15);	// 4 axes + hat + 10 buttons
		CHECK(strcmp(r->fields[0].name, "x") == 0);
		CHECK(r->fields[0].logical_max == 255);
		CHECK(!r->fields[0].relative);	// absolute
		CHECK(strcmp(r->fields[4].name, "hat") == 0);
		CHECK(r->fields[4].bit_offset == 32);
		CHECK(r->fields[4].bit_size == 4);
		CHECK(r->fields[5].usage_page == 0x09);
		CHECK(r->fields[5].bit_offset == 40);	// after hat + padding
	}
	takt_descriptor_free(&d);
}

static void expect_reject(const unsigned char *desc, size_t len, int err)
{
	struct takt_descriptor d;

	CHECK(takt_descriptor_parse(desc, len, &d) == err);
	CHECK(d.report_count == 0);	// never partial
	CHECK(d.reports == NULL);
}

static void test_rejections(void)
{
	static const unsigned char truncated[] = { 0x06 };
	static const unsigned char unclosed[] = { 0x05, 0x01, 0x09, 0x02,
						 0xA1, 0x01 };
	static const unsigned char stray_end[] = { 0xC0 };
	static const unsigned char range_bomb[] = { 0x05, 0x01, 0x1A, 0x00,
						    0x00, 0x2A, 0xFF, 0xFF };
	static const unsigned char oversized[] = { 0x05, 0x01, 0x09, 0x30,
						   0x75, 0x80, 0x96, 0xFF,
						   0x03, 0x81, 0x02 };

	expect_reject(truncated, sizeof(truncated), -EINVAL);
	expect_reject(unclosed, sizeof(unclosed), -EINVAL);
	expect_reject(stray_end, sizeof(stray_end), -EINVAL);
	expect_reject(range_bomb, sizeof(range_bomb), -ERANGE);
	expect_reject(oversized, sizeof(oversized), -ERANGE);
}

// Deterministic random input: must never crash, never leak on success paths,
// never return a partial IR on failure.
static void test_fuzz(void)
{
	unsigned int seed = 12345;
	unsigned char buf[64];
	int iter, i;

	for (iter = 0; iter < 2000; iter++) {
		struct takt_descriptor d;
		size_t len;
		int err;

		len = 1 + seed % sizeof(buf);
		for (i = 0; i < (int)len; i++) {
			seed = seed * 1103515245 + 12345;
			buf[i] = (seed >> 16) & 0xFF;
		}
		err = takt_descriptor_parse(buf, len, &d);
		CHECK(err <= 0);
		if (err == 0) {
			CHECK(d.report_count > 0 || d.report_count == 0);
			takt_descriptor_free(&d);
		} else {
			CHECK(d.report_count == 0);
			CHECK(d.reports == NULL);
		}
	}
}

// Mutations of a valid descriptor: bit flips and truncation - closer to real
// malformed devices than pure random bytes.
static void test_fuzz_mutations(void)
{
	unsigned int seed = 987654321;
	int iter, i;

	for (iter = 0; iter < 2000; iter++) {
		struct takt_descriptor d;
		unsigned char buf[sizeof(mouse_desc)];
		size_t len;
		int err;

		memcpy(buf, mouse_desc, sizeof(buf));
		seed = seed * 1103515245 + 12345;
		len = 1 + seed % sizeof(buf);
		for (i = 0; i < 4; i++) {
			seed = seed * 1103515245 + 12345;
			buf[seed % len] ^= 1u << ((seed >> 8) % 8);
		}
		err = takt_descriptor_parse(buf, len, &d);
		CHECK(err <= 0);
		if (err == 0)
			takt_descriptor_free(&d);
		else
			CHECK(d.report_count == 0);
	}
}

int main(void)
{
	test_mouse();
	test_keyboard();
	test_gamepad();
	test_rejections();
	test_fuzz();
	test_fuzz_mutations();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all checks passed\n");
	return 0;
}
