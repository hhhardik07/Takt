// takt CLI - Phase 1: device discovery only.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static int cmd_inspect(int id)
{
	struct hid_interface h;
	unsigned char *desc;
	int len, i;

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
	free(desc);
	return 0;
}

static void usage(void)
{
	fprintf(stderr, "usage: takt devices\n       takt inspect <hid_id>\n");
}

int main(int argc, char **argv)
{
	if (argc == 3 && strcmp(argv[1], "inspect") == 0)
		return cmd_inspect(atoi(argv[2]));
	if (argc == 2 && strcmp(argv[1], "devices") == 0)
		return cmd_devices();
	usage();
	return 1;
}
