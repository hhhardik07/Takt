// Descriptor IR -> BPF field layout. Pure logic, no sysfs or BPF calls, so the
// unit test can feed it fixtures directly.
#include <errno.h>
#include <string.h>

#include "takt/layout.h"

#define USAGE_PAGE_GENERIC_DESKTOP 0x01
#define USAGE_X 0x30
#define USAGE_Y 0x31

static const struct takt_field *find_axis(const struct takt_report *r,
					  unsigned int usage)
{
	size_t i;

	for (i = 0; i < r->field_count; i++) {
		const struct takt_field *f = &r->fields[i];

		if (f->usage_page == USAGE_PAGE_GENERIC_DESKTOP &&
		    f->usage == usage)
			return f;
	}
	return NULL;
}

static void fill_field(struct takt_field_cfg *c, const struct takt_field *f)
{
	memset(c, 0, sizeof(*c));
	c->bit_offset = f->bit_offset;
	c->bit_size = f->bit_size;
	c->logical_min = f->logical_min;
	c->logical_max = f->logical_max;
	c->is_signed = f->is_signed;
	c->relative = f->relative;
	// scale_num/scale_den stay 0 ("leave untouched") until CONFIG sets them.
}

static int reject(const char **reason, const char *why, struct takt_report_cfg *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	*reason = why;
	return -ENOTSUP;
}

int takt_layout_from_descriptor(const struct takt_descriptor *d,
				struct takt_report_cfg *cfg, const char **reason)
{
	const struct takt_report *r = NULL;
	const struct takt_field *x = NULL, *y = NULL;
	unsigned int bytes;
	size_t i;

	memset(cfg, 0, sizeof(*cfg));
	for (i = 0; i < d->report_count && !r; i++) {
		const struct takt_report *c = &d->reports[i];

		if (c->type != TAKT_INPUT)
			continue;
		x = find_axis(c, USAGE_X);
		y = find_axis(c, USAGE_Y);
		if (x && y)
			r = c;
	}
	if (!r)
		return reject(reason, "no input report with X and Y", cfg);
	if (x->kind != TAKT_VARIABLE || y->kind != TAKT_VARIABLE)
		return reject(reason, "X/Y are not variable fields", cfg);
	if (x->bit_size < 1 || x->bit_size > 32 ||
	    y->bit_size < 1 || y->bit_size > 32)
		return reject(reason, "X/Y width outside 1..32 bits", cfg);
	if (x->logical_min > x->logical_max || y->logical_min > y->logical_max)
		return reject(reason, "inverted logical range", cfg);

	// The BPF hook only has inlined branches for 3-, 6- and 7-byte reports.
	bytes = (r->payload_bits + 7) / 8;
	// A numbered report carries its ID byte at data[0], which the hook sees
	// as part of the buffer, so the on-the-wire size is one byte larger.
	if (r->id != 0)
		bytes += 1;
	if (bytes != 3 && bytes != 6 && bytes != 7)
		return reject(reason, "report is not 3, 6 or 7 bytes", cfg);

	fill_field(&cfg->x, x);
	fill_field(&cfg->y, y);
	// The parser's bit offsets are relative to the payload. For a numbered
	// report the hook sees the ID byte first, so shift every offset past it.
	if (r->id != 0) {
		cfg->x.bit_offset += 8;
		cfg->y.bit_offset += 8;
	}
	cfg->payload_size = bytes;
	cfg->report_id = r->id;
	return 0;
}
