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
	// The parser's bit offsets start after any Report ID byte, and the
	// transform cannot see that byte. Refuse rather than shift every bit.
	if (r->id != 0)
		return reject(reason, "numbered reports are not supported yet", cfg);
	if (x->kind != TAKT_VARIABLE || y->kind != TAKT_VARIABLE)
		return reject(reason, "X/Y are not variable fields", cfg);
	if (x->bit_size < 1 || x->bit_size > 32 ||
	    y->bit_size < 1 || y->bit_size > 32)
		return reject(reason, "X/Y width outside 1..32 bits", cfg);
	if (x->logical_min > x->logical_max || y->logical_min > y->logical_max)
		return reject(reason, "inverted logical range", cfg);

	// The BPF hook only has inlined branches for 3- and 6-byte reports.
	bytes = (r->payload_bits + 7) / 8;
	if (bytes != 3 && bytes != 6)
		return reject(reason, "report is not 3 or 6 bytes", cfg);

	fill_field(&cfg->x, x);
	fill_field(&cfg->y, y);
	cfg->payload_size = bytes;
	return 0;
}
