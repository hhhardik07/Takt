// HID report descriptor parser -> Takt IR.
//
// The parser is a state machine over items: every byte stream is a sequence of
// items, each with a type (main/global/local), a tag and up to 4 data bytes.
// Global state persists until changed; local state (usages) is cleared after
// every main item. Bit offsets are tracked separately per (report id, type).
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "takt/descriptor.h"

// Hard limits - the spec's "no OOB parsing, no uncontrolled allocation".
#define MAX_DESCRIPTOR_LEN	65536
#define MAX_REPORT_BITS		65536	// real vendor feature reports reach ~9K bits
#define MAX_REPORT_SIZE		128
#define MAX_FIELDS		16384	// real touchpads declare >1K fields per report
// shortcut: usage ranges are expanded eagerly, capped at 4096 entries;
// real vendor-defined ranges reach ~600. Upgrade to lazy range entries
// if a real device ever exceeds this.
#define MAX_USAGES		4096
#define MAX_COLLECTION_DEPTH	16
#define MAX_GLOBAL_STACK	8

struct global_state {
	unsigned int usage_page;
	int logical_min;
	int logical_max;
	unsigned int report_size;
	unsigned int report_count;
	unsigned int report_id;
};

struct usage_entry {
	unsigned int page;
	unsigned int usage;
};

struct parser {
	const unsigned char *data;
	size_t len;
	size_t pos;

	struct global_state global;
	struct global_state stack[MAX_GLOBAL_STACK];
	unsigned int stack_depth;

	struct usage_entry usages[MAX_USAGES];
	unsigned int usage_count;
	unsigned int usage_min;
	unsigned int usage_max;
	bool has_usage_range;

	unsigned int collection_depth;
	unsigned int total_fields;
	struct takt_descriptor *out;
};

static unsigned int read_value(const unsigned char *d, unsigned int size)
{
	unsigned int v = 0, i;

	for (i = 0; i < size; i++)
		v |= (unsigned int)d[i] << (8 * i);
	return v;
}

// HID logical values are little-endian and sign-extended to their item size.
static int sign_extend(unsigned int value, unsigned int size)
{
	switch (size) {
	case 1:
		return (int8_t)value;
	case 2:
		return (int16_t)value;
	case 4:
		return (int32_t)value;
	default:
		return 0;
	}
}

static struct takt_report *report_get(struct parser *p, enum takt_report_type type,
				      unsigned int id)
{
	struct takt_report *r;
	size_t i;

	for (i = 0; i < p->out->report_count; i++) {
		r = &p->out->reports[i];
		if (r->type == type && r->id == id)
			return r;
	}
	r = realloc(p->out->reports, (p->out->report_count + 1) * sizeof(*r));
	if (!r)
		return NULL;
	p->out->reports = r;
	r = &p->out->reports[p->out->report_count++];
	memset(r, 0, sizeof(*r));
	r->type = type;
	r->id = id;
	return r;
}

static void field_name(struct takt_field *f)
{
	const char *n = NULL;

	if (f->usage_page == 0x09) {
		n = "buttons";
	} else if (f->usage_page == 0x01) {
		switch (f->usage) {
		case 0x30: n = "x"; break;
		case 0x31: n = "y"; break;
		case 0x32: n = "z"; break;
		case 0x38: n = "wheel"; break;
		case 0x39: n = "hat"; break;
		}
	}
	if (n)
		snprintf(f->name, sizeof(f->name), "%s", n);
	else
		snprintf(f->name, sizeof(f->name), "usage_%x_%x",
			 f->usage_page, f->usage);
}

// Appends one field to r. payload_bits doubles as the running bit offset
// during parsing and as the final payload size once parsing is done.
static int field_add(struct parser *p, struct takt_report *r,
		     enum takt_report_type type, unsigned int usage_index,
		     unsigned int count, enum takt_field_kind kind,
		     bool relative)
{
	const struct global_state *g = &p->global;
	struct usage_entry u = { 0, 0 };
	struct takt_field *f;

	if (p->total_fields >= MAX_FIELDS)
		return -ERANGE;
	if (r->payload_bits + g->report_size * count > MAX_REPORT_BITS)
		return -ERANGE;

	if (r->field_count == r->fields_capacity) {
		size_t cap = r->fields_capacity ? r->fields_capacity * 2 : 16;
		struct takt_field *tmp = realloc(r->fields, cap * sizeof(*tmp));

		if (!tmp)
			return -ENOMEM;
		r->fields = tmp;
		r->fields_capacity = cap;
	}
	f = &r->fields[r->field_count++];
	memset(f, 0, sizeof(*f));

	if (p->usage_count) {
		unsigned int idx = usage_index < p->usage_count ?
				   usage_index : p->usage_count - 1;
		u = p->usages[idx];
	}

	f->usage_page = u.page;
	f->usage = u.usage;
	f->bit_offset = r->payload_bits;
	f->bit_size = g->report_size;
	f->logical_min = g->logical_min;
	f->logical_max = g->logical_max;
	f->count = count;
	f->kind = kind;
	f->is_signed = g->logical_min < 0;
	f->relative = relative;
	f->report_id = g->report_id;
	f->type = type;
	field_name(f);

	r->payload_bits += g->report_size * count;
	p->total_fields++;
	return 0;
}

static int handle_data_item(struct parser *p, enum takt_report_type type,
			    unsigned int flags)
{
	unsigned int size = p->global.report_size;
	unsigned int count = p->global.report_count;
	bool constant = flags & 0x1;
	bool variable = flags & 0x2;
	bool relative = flags & 0x4;
	struct takt_report *r;
	unsigned int i;
	int err;

	if (size > MAX_REPORT_SIZE ||
	    (size && count > MAX_REPORT_BITS / size))
		return -ERANGE;

	r = report_get(p, type, p->global.report_id);
	if (!r)
		return -ENOMEM;

	if (constant) {
		// padding: consumes bits, produces no field
		if (r->payload_bits + size * count > MAX_REPORT_BITS)
			return -ERANGE;
		r->payload_bits += size * count;
		return 0;
	}
	if (!variable) {
		if (count == 0)
			return 0;
		return field_add(p, r, type, 0, count, TAKT_ARRAY, relative);
	}
	for (i = 0; i < count; i++) {
		err = field_add(p, r, type, i, 1, TAKT_VARIABLE, relative);
		if (err)
			return err;
	}
	return 0;
}

static void set_device_class(struct parser *p)
{
	const struct usage_entry *u = &p->usages[0];
	const char *cls = "unknown";

	if (u->page == 0x01) {
		switch (u->usage) {
		case 0x02: cls = "mouse"; break;
		case 0x05: cls = "gamepad"; break;
		case 0x06: cls = "keyboard"; break;
		}
	}
	snprintf(p->out->device_class, sizeof(p->out->device_class), "%s", cls);
}

static int handle_main(struct parser *p, unsigned int tag, unsigned int value)
{
	switch (tag) {
	case 0x8:
		return handle_data_item(p, TAKT_INPUT, value);
	case 0x9:
		return handle_data_item(p, TAKT_OUTPUT, value);
	case 0xB:
		return handle_data_item(p, TAKT_FEATURE, value);
	case 0xA:	// Collection
		if (p->collection_depth >= MAX_COLLECTION_DEPTH)
			return -ERANGE;
		if (value == 0x01 && p->out->device_class[0] == '\0' &&
		    p->usage_count)
			set_device_class(p);
		p->collection_depth++;
		return 0;
	case 0xC:	// End Collection
		if (p->collection_depth == 0)
			return -EINVAL;
		p->collection_depth--;
		return 0;
	default:
		return 0;	// reserved main tag
	}
}

static int handle_global(struct parser *p, unsigned int tag, unsigned int value,
			 unsigned int size)
{
	switch (tag) {
	case 0x0:
		p->global.usage_page = value;
		break;
	case 0x1:
		p->global.logical_min = sign_extend(value, size);
		break;
	case 0x2:
		p->global.logical_max = sign_extend(value, size);
		break;
	case 0x7:
		p->global.report_size = value;
		break;
	case 0x8:
		p->global.report_id = value;
		break;
	case 0x9:
		p->global.report_count = value;
		break;
	case 0xA:	// Push
		if (p->stack_depth >= MAX_GLOBAL_STACK)
			return -ERANGE;
		p->stack[p->stack_depth++] = p->global;
		break;
	case 0xB:	// Pop
		if (p->stack_depth == 0)
			return -EINVAL;
		p->global = p->stack[--p->stack_depth];
		break;
	default:
		break;	// physical min/max, unit, unit exponent: unused
	}
	return 0;
}

static int usage_add(struct parser *p, unsigned int page, unsigned int usage)
{
	if (p->usage_count >= MAX_USAGES)
		return -ERANGE;
	p->usages[p->usage_count].page = page;
	p->usages[p->usage_count].usage = usage;
	p->usage_count++;
	return 0;
}

static int handle_local(struct parser *p, unsigned int tag, unsigned int value,
			unsigned int size)
{
	unsigned int u;

	switch (tag) {
	case 0x0:	// Usage (4-byte form carries its own usage page)
		if (size == 4)
			return usage_add(p, value >> 16, value & 0xFFFF);
		return usage_add(p, p->global.usage_page, value);
	case 0x1:	// Usage Minimum
		p->usage_min = value;
		p->has_usage_range = true;
		break;
	case 0x2:	// Usage Maximum
		p->usage_max = value;
		p->has_usage_range = true;
		break;
	default:
		break;	// Designator, String, Delimiter: unused
	}
	if (p->has_usage_range && tag == 0x2) {
		if (p->usage_max < p->usage_min)
			return -EINVAL;
		if (p->usage_max - p->usage_min + 1 > MAX_USAGES - p->usage_count)
			return -ERANGE;
		for (u = p->usage_min; u <= p->usage_max; u++) {
			int err = usage_add(p, p->global.usage_page, u);

			if (err)
				return err;
		}
		p->has_usage_range = false;
	}
	return 0;
}

static void clear_local(struct parser *p)
{
	p->usage_count = 0;
	p->usage_min = 0;
	p->usage_max = 0;
	p->has_usage_range = false;
}

int takt_descriptor_parse(const unsigned char *data, size_t len,
			  struct takt_descriptor *out)
{
	struct parser p;
	int err = 0;

	if (!data || !out || len == 0 || len > MAX_DESCRIPTOR_LEN)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	memset(&p, 0, sizeof(p));
	p.data = data;
	p.len = len;
	p.out = out;

	while (p.pos < p.len) {
		unsigned int prefix = data[p.pos++];
		unsigned int size, type, tag, value = 0;

		if (prefix == 0xFE) {	// long item: size, tag, payload
			if (p.pos + 2 > p.len) {
				err = -EINVAL;
				break;
			}
			size = data[p.pos];
			p.pos += 2;
			if (p.pos + size > p.len) {
				err = -EINVAL;
				break;
			}
			p.pos += size;
			continue;
		}

		size = prefix & 0x3;
		if (size == 3)
			size = 4;
		type = (prefix >> 2) & 0x3;
		tag = prefix >> 4;
		if (p.pos + size > p.len) {
			err = -EINVAL;
			break;
		}
		value = read_value(data + p.pos, size);
		p.pos += size;

		switch (type) {
		case 0:
			err = handle_main(&p, tag, value);
			clear_local(&p);
			break;
		case 1:
			err = handle_global(&p, tag, value, size);
			break;
		case 2:
			err = handle_local(&p, tag, value, size);
			break;
		default:
			break;	// reserved type
		}
		if (err)
			break;
	}

	if (!err && p.collection_depth != 0)
		err = -EINVAL;	// unclosed collection: ambiguous layout
	if (!err && out->device_class[0] == '\0')
		snprintf(out->device_class, sizeof(out->device_class), "unknown");
	if (err) {
		takt_descriptor_free(out);
		memset(out, 0, sizeof(*out));
	}
	return err;
}

void takt_descriptor_free(struct takt_descriptor *d)
{
	size_t i;

	if (!d)
		return;
	for (i = 0; i < d->report_count; i++)
		free(d->reports[i].fields);
	free(d->reports);
	d->reports = NULL;
	d->report_count = 0;
}
