#ifndef TAKT_DESCRIPTOR_H
#define TAKT_DESCRIPTOR_H

#include <stdbool.h>
#include <stddef.h>

// HID report descriptor IR - the validated, structured view of a descriptor
// every later stage (transforms, hardware config) reads instead of raw bytes.

enum takt_report_type { TAKT_INPUT = 0, TAKT_OUTPUT, TAKT_FEATURE };
enum takt_field_kind { TAKT_VARIABLE = 0, TAKT_ARRAY };

struct takt_field {
	unsigned int usage_page;
	unsigned int usage;
	unsigned int bit_offset;	// within the report payload
	unsigned int bit_size;
	int logical_min;
	int logical_max;
	unsigned int count;		// array fields: entries per field
	enum takt_field_kind kind;
	bool is_signed;			// from logical_min < 0
	bool relative;
	unsigned int report_id;
	enum takt_report_type type;
	char name[32];
};

struct takt_report {
	enum takt_report_type type;
	unsigned int id;
	unsigned int payload_bits;	// total size of the report payload
	struct takt_field *fields;
	size_t field_count;
	size_t fields_capacity;	// internal growth bookkeeping, not part of the IR
};

struct takt_descriptor {
	char device_class[16];		// "mouse", "gamepad", "keyboard", "unknown"
	struct takt_report *reports;
	size_t report_count;
};

// Parses a raw HID report descriptor into IR. On success returns 0 and fills
// *out (release it with takt_descriptor_free). On any malformed, oversized or
// unsupported input returns a negative errno-style value and leaves *out
// empty - never partial.
int takt_descriptor_parse(const unsigned char *data, size_t len,
			  struct takt_descriptor *out);

void takt_descriptor_free(struct takt_descriptor *d);

#endif
