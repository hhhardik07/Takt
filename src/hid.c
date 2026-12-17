// HID device discovery over sysfs - no libudev needed for enumeration.
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "takt/hid.h"

#define HID_MAX_DESCRIPTOR 65536

// Pulls HID_NAME out of a device's uevent file.
static void read_name(const char *uevent_path, char *name, size_t len)
{
	char line[256];
	FILE *f;

	name[0] = '\0';
	f = fopen(uevent_path, "r");
	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "HID_NAME=", 9) == 0) {
			char *value = line + 9;

			strncpy(name, value, len - 1);
			name[len - 1] = '\0';
			name[strcspn(name, "\n")] = '\0';
			break;
		}
	}
	fclose(f);
}

// Parses one entry name like 0003:046D:C52B.0007. Returns -1 if it isn't one.
static int parse_entry(const char *base, const char *entry,
		       struct hid_interface *h)
{
	unsigned int bus, vendor, product;
	char uevent[PATH_MAX + 8];
	int id;

	if (sscanf(entry, "%x:%x:%x.%d", &bus, &vendor, &product, &id) != 4)
		return -1;

	memset(h, 0, sizeof(*h));
	h->id = id;
	h->bus = bus;
	h->vendor = vendor;
	h->product = product;
	snprintf(h->sysfs_path, sizeof(h->sysfs_path), "%s/%s", base, entry);
	snprintf(uevent, sizeof(uevent), "%s/uevent", h->sysfs_path);
	read_name(uevent, h->name, sizeof(h->name));
	return 0;
}

static int compare_id(const void *a, const void *b)
{
	const struct hid_interface *ha = a, *hb = b;

	return (ha->id > hb->id) - (ha->id < hb->id);
}

int hid_list(const char *base, struct hid_interface **out)
{
	struct hid_interface *arr;
	struct dirent *de;
	DIR *dir;
	int n = 0, cap = 16;

	dir = opendir(base);
	if (!dir)
		return -1;
	arr = malloc(cap * sizeof(*arr));
	if (!arr) {
		closedir(dir);
		return -1;
	}
	while ((de = readdir(dir))) {
		struct hid_interface h;

		if (parse_entry(base, de->d_name, &h))
			continue;
		if (n == cap) {
			struct hid_interface *tmp;

			cap *= 2;
			tmp = realloc(arr, cap * sizeof(*arr));
			if (!tmp) {
				free(arr);
				closedir(dir);
				return -1;
			}
			arr = tmp;
		}
		arr[n++] = h;
	}
	closedir(dir);
	qsort(arr, n, sizeof(*arr), compare_id);
	*out = arr;
	return n;
}

int hid_find(const char *base, int id, struct hid_interface *out)
{
	struct hid_interface *list;
	int n, i;

	n = hid_list(base, &list);
	if (n < 0)
		return -errno;
	for (i = 0; i < n; i++) {
		if (list[i].id == id) {
			*out = list[i];
			free(list);
			return 0;
		}
	}
	free(list);
	return -ENODEV;
}

int hid_read_descriptor(const struct hid_interface *iface, unsigned char **out)
{
	char path[PATH_MAX + 24];
	unsigned char *buf;
	size_t size;
	FILE *f;

	snprintf(path, sizeof(path), "%s/report_descriptor", iface->sysfs_path);
	f = fopen(path, "rb");
	if (!f)
		return -1;
	// sysfs attributes report a fixed st_size (4096) whatever their real
	// length, so read until EOF instead of trusting fstat.
	buf = malloc(HID_MAX_DESCRIPTOR);
	if (!buf) {
		fclose(f);
		return -1;
	}
	size = fread(buf, 1, HID_MAX_DESCRIPTOR, f);
	fclose(f);
	if (size == 0) {
		free(buf);
		return -1;
	}
	*out = buf;
	return (int)size;
}
