#ifndef TAKT_HID_H
#define TAKT_HID_H

#include <limits.h>
#include <stddef.h>

// One HID interface as exposed by /sys/bus/hid/devices.
struct hid_interface {
	int id;			// HID system id (last field of 0003:VVVV:PPPP.NNNN)
	unsigned int bus;
	unsigned int vendor;
	unsigned int product;
	char name[128];
	char sysfs_path[PATH_MAX];
};

// Enumerate HID interfaces under base ("/sys/bus/hid/devices" in production,
// a fixture directory in tests), sorted by id. Returns the count, or -1 on
// error. *out is malloc'd and owned by the caller.
int hid_list(const char *base, struct hid_interface **out);

// Find one interface by HID system id. Returns 0, or -ENODEV if missing.
int hid_find(const char *base, int id, struct hid_interface *out);

// Read the raw report descriptor of an interface. Returns its length with
// *out malloc'd, or -1 when the descriptor is missing or unreadable.
int hid_read_descriptor(const struct hid_interface *iface, unsigned char **out);

#endif
