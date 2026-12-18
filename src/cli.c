// takt CLI - Phase 1: device discovery and hotplug monitoring.
#include <errno.h>
#include <libudev.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "takt/descriptor.h"
#include "takt/hid.h"

#define HID_SYSFS "/sys/bus/hid/devices"

static int cmd_devices(void)
{
	struct hid_interface *list;
	int n, i;

	n = hid_list(HID_SYSFS, &list);
	if (n < 0) {
		perror("cannot enumerate " HID_SYSFS);
		return 1;
	}
	printf("%-4s %-16s %s\n", "ID", "BUS:VID:PID", "NAME");
	for (i = 0; i < n; i++)
		printf("%-4d %04x:%04x:%-4x %s\n", list[i].id, list[i].bus,
		       list[i].vendor, list[i].product,
		       list[i].name[0] ? list[i].name : "(unknown)");
	free(list);
	return 0;
}

static const char *report_type_name(enum takt_report_type t)
{
	switch (t) {
	case TAKT_INPUT:
		return "input";
	case TAKT_OUTPUT:
		return "output";
	case TAKT_FEATURE:
		return "feature";
	}
	return "?";
}

// Descriptor diagnostics: parse the raw bytes into IR and print a summary.
// Returns nonzero when the descriptor is rejected.
static int print_descriptor_ir(const unsigned char *desc, int len)
{
	struct takt_descriptor d;
	size_t i, j;
	int err;

	err = takt_descriptor_parse(desc, len, &d);
	if (err) {
		fprintf(stderr, "parsed IR: rejected (%s)\n", strerror(-err));
		return 1;
	}
	printf("class:   %s\n", d.device_class);
	for (i = 0; i < d.report_count; i++) {
		const struct takt_report *r = &d.reports[i];

		printf("  %s report %u: %u bits\n", report_type_name(r->type),
		       r->id, r->payload_bits);
		for (j = 0; j < r->field_count; j++) {
			const struct takt_field *f = &r->fields[j];

			printf("    %-10s %02x:%02x off %3u size %2u x%u %s%s%s\n",
			       f->name, f->usage_page, f->usage, f->bit_offset,
			       f->bit_size, f->count,
			       f->kind == TAKT_ARRAY ? "array" : "var",
			       f->is_signed ? " signed" : "",
			       f->relative ? " rel" : "");
		}
	}
	takt_descriptor_free(&d);
	return 0;
}

static int cmd_inspect(int id)
{
	struct hid_interface h;
	unsigned char *desc;
	int len, i, err;

	if (hid_find(HID_SYSFS, id, &h)) {
		fprintf(stderr, "no HID interface with id %d\n", id);
		return 1;
	}
	printf("id:      %d\n", h.id);
	printf("bus:     %04x\n", h.bus);
	printf("vendor:  %04x\n", h.vendor);
	printf("product: %04x\n", h.product);
	printf("name:    %s\n", h.name[0] ? h.name : "(unknown)");
	printf("sysfs:   %s\n", h.sysfs_path);

	len = hid_read_descriptor(&h, &desc);
	if (len < 0) {
		fprintf(stderr,
			"report descriptor: unavailable (permissions or unsupported device)\n");
		return 1;
	}
	printf("report descriptor (%d bytes):\n", len);
	for (i = 0; i < len; i++)
		printf("%02x%s", desc[i], (i + 1) % 16 == 0 ? "\n" : " ");
	if (len % 16)
		printf("\n");
	err = print_descriptor_ir(desc, len);
	free(desc);
	return err;
}

// Prints HID add/remove events until interrupted (Ctrl-C).
static int cmd_monitor(void)
{
	struct udev *udev;
	struct udev_monitor *mon;
	struct pollfd pfd;

	udev = udev_new();
	if (!udev) {
		fprintf(stderr, "cannot create udev context\n");
		return 1;
	}
	mon = udev_monitor_new_from_netlink(udev, "udev");
	if (!mon) {
		fprintf(stderr, "cannot create udev monitor\n");
		udev_unref(udev);
		return 1;
	}
	udev_monitor_filter_add_match_subsystem_devtype(mon, "hid", NULL);
	if (udev_monitor_enable_receiving(mon)) {
		fprintf(stderr, "cannot enable udev monitor\n");
		udev_monitor_unref(mon);
		udev_unref(udev);
		return 1;
	}

	pfd = (struct pollfd){ .fd = udev_monitor_get_fd(mon), .events = POLLIN };
	printf("watching HID devices (Ctrl-C to stop)\n");
	fflush(stdout);
	for (;;) {
		struct udev_device *dev;
		const char *action, *sysname, *name;

		if (poll(&pfd, 1, -1) < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}
		dev = udev_monitor_receive_device(mon);
		if (!dev)
			continue;
		action = udev_device_get_action(dev);
		sysname = udev_device_get_sysname(dev);
		name = udev_device_get_property_value(dev, "HID_NAME");
		if (action && sysname)
			printf("%-6s %s %s\n", action, sysname, name ? name : "");
		fflush(stdout);
		udev_device_unref(dev);
	}

	udev_monitor_unref(mon);
	udev_unref(udev);
	return 0;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: takt devices\n"
		"       takt inspect <hid_id>\n"
		"       takt monitor\n");
}

int main(int argc, char **argv)
{
	if (argc == 3 && strcmp(argv[1], "inspect") == 0) {
		char *end;
		long id = strtol(argv[2], &end, 10);

		if (*end || end == argv[2]) {
			fprintf(stderr, "invalid HID id: %s\n", argv[2]);
			return 1;
		}
		return cmd_inspect((int)id);
	}
	if (argc == 2 && strcmp(argv[1], "devices") == 0)
		return cmd_devices();
	if (argc == 2 && strcmp(argv[1], "monitor") == 0)
		return cmd_monitor();
	usage();
	return 1;
}
