// Phase 0 PoC: prove the HID-BPF chain end to end on a UHID virtual mouse.
//
//   compile -> load -> attach -> observe -> detach -> normal processing resumes
//
// Flow:
//   1. create a virtual HID mouse over /dev/uhid (we own descriptor and reports)
//   2. find its HID system id in /sys/bus/hid/devices
//   3. load the struct_ops program bound to that id, attach the link
//   4. send a report: the hook's counter must move
//   5. destroy the link, send again: counter frozen, evdev still delivers REL_X
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uhid.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "observe.skel.h"

#define DEVICE_NAME "Takt virtual mouse"
#define VENDOR_ID   0x1209
#define PRODUCT_ID  0x0001

// Minimal 3-button relative mouse.
static const unsigned char mouse_desc[] = {
	0x05, 0x01,	// Usage Page (Generic Desktop)
	0x09, 0x02,	// Usage (Mouse)
	0xA1, 0x01,	// Collection (Application)
	0x09, 0x01,	//   Usage (Pointer)
	0xA1, 0x00,	//   Collection (Physical)
	0x05, 0x09,	//     Usage Page (Button)
	0x19, 0x01,	//     Usage Minimum (1)
	0x29, 0x03,	//     Usage Maximum (3)
	0x15, 0x00,	//     Logical Minimum (0)
	0x25, 0x01,	//     Logical Maximum (1)
	0x95, 0x03,	//     Report Count (3)
	0x75, 0x01,	//     Report Size (1)
	0x81, 0x02,	//     Input (Data,Var,Abs)
	0x95, 0x01,	//     Report Count (1)
	0x75, 0x05,	//     Report Size (5)
	0x81, 0x03,	//     Input (Const,Var,Abs) - padding
	0x05, 0x01,	//     Usage Page (Generic Desktop)
	0x09, 0x30,	//     Usage (X)
	0x09, 0x31,	//     Usage (Y)
	0x15, 0x81,	//     Logical Minimum (-127)
	0x25, 0x7F,	//     Logical Maximum (127)
	0x75, 0x08,	//     Report Size (8)
	0x95, 0x02,	//     Report Count (2)
	0x81, 0x06,	//     Input (Data,Var,Rel)
	0xC0,		//   End Collection
	0xC0,		// End Collection
};

static void sleep_ms(int ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

static int uhid_create(int *fd_out)
{
	struct uhid_event ev = {};
	int fd = open("/dev/uhid", O_RDWR | O_CLOEXEC);

	if (fd < 0) {
		perror("open /dev/uhid");
		return -1;
	}

	ev.type = UHID_CREATE2;
	strcpy((char *)ev.u.create2.name, DEVICE_NAME);
	ev.u.create2.bus = BUS_USB;
	ev.u.create2.vendor = VENDOR_ID;
	ev.u.create2.product = PRODUCT_ID;
	ev.u.create2.version = 1;
	ev.u.create2.rd_size = sizeof(mouse_desc);
	memcpy(ev.u.create2.rd_data, mouse_desc, sizeof(mouse_desc));

	if (write(fd, &ev, sizeof(ev)) < 0) {
		perror("UHID_CREATE2");
		close(fd);
		return -1;
	}
	*fd_out = fd;
	return 0;
}

// HID system id = the number after the last dot of e.g. 0003:1209:0001.0007
// Registration after UHID_CREATE2 is asynchronous, so retry briefly.
static int find_hid_id(void)
{
	int attempt;

	for (attempt = 0; attempt < 40; attempt++) {
		DIR *dir = opendir("/sys/bus/hid/devices");
		struct dirent *de;

		if (!dir) {
			perror("opendir /sys/bus/hid/devices");
			return -1;
		}
		while ((de = readdir(dir))) {
			unsigned int bus, vendor, product;
			int id;

			if (sscanf(de->d_name, "%x:%x:%x.%d", &bus, &vendor, &product, &id) != 4)
				continue;
			if (vendor == VENDOR_ID && product == PRODUCT_ID) {
				closedir(dir);
				return id;
			}
		}
		closedir(dir);
		sleep_ms(50);
	}
	return -1;
}

// The input node appears a moment after the HID device; retry briefly.
static int find_event_fd(void)
{
	char path[64], name[256];
	int attempt, n;

	for (attempt = 0; attempt < 40; attempt++) {
		for (n = 0; n < 64; n++) {
			int fd;

			snprintf(path, sizeof(path), "/dev/input/event%d", n);
			fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
			if (fd < 0)
				continue;
			memset(name, 0, sizeof(name));
			if (ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name) >= 0 &&
			    strcmp(name, DEVICE_NAME) == 0)
				return fd;
			close(fd);
		}
		sleep_ms(50);
	}
	return -1;
}

static int send_report(int fd, int dx)
{
	struct uhid_event ev = {};

	ev.type = UHID_INPUT2;
	ev.u.input2.size = 3;
	ev.u.input2.data[0] = 0;			// buttons
	ev.u.input2.data[1] = (unsigned char)dx;	// X
	ev.u.input2.data[2] = 0;			// Y

	return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

static int wait_rel_x(int fd, int timeout_ms)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	struct input_event iev;

	while (poll(&pfd, 1, timeout_ms) > 0) {
		while (read(fd, &iev, sizeof(iev)) == sizeof(iev)) {
			if (iev.type == EV_REL && iev.code == REL_X)
				return 0;
		}
	}
	return -1;
}

static __u64 read_count(struct observe_bpf *skel)
{
	__u32 key = 0;
	__u64 value = 0;

	bpf_map_lookup_elem(bpf_map__fd(skel->maps.report_count), &key, &value);
	return value;
}

int main(void)
{
	struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
	struct observe_bpf *skel = NULL;
	struct bpf_link *link = NULL;
	int uhid_fd = -1, event_fd = -1;
	__u64 attached, detached;
	size_t sz = 0;
	int *hid_id_field, hid_id, err = 1;

	setrlimit(RLIMIT_MEMLOCK, &rl);

	if (uhid_create(&uhid_fd))
		goto out;
	printf("virtual mouse created\n");

	hid_id = find_hid_id();
	if (hid_id < 0) {
		fprintf(stderr, "virtual device never showed up in /sys/bus/hid/devices\n");
		goto out;
	}
	printf("hid_id = %d\n", hid_id);

	skel = observe_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open skeleton\n");
		goto out;
	}

	// hid_id is the first member of struct hid_bpf_ops (asserted in the BPF
	// source), so it sits at offset 0 of the struct_ops initial value.
	hid_id_field = bpf_map__initial_value(skel->maps.hid_ops, &sz);
	if (!hid_id_field || sz < sizeof(int)) {
		fprintf(stderr, "cannot access struct_ops initial value\n");
		goto out;
	}
	*hid_id_field = hid_id;

	if (observe_bpf__load(skel)) {
		fprintf(stderr, "failed to load BPF program\n");
		goto out;
	}

	link = bpf_map__attach_struct_ops(skel->maps.hid_ops);
	if (!link) {
		fprintf(stderr, "failed to attach struct_ops link\n");
		goto out;
	}

	send_report(uhid_fd, 5);
	sleep_ms(100);
	attached = read_count(skel);
	printf("attached: report counter = %llu\n", (unsigned long long)attached);

	bpf_link__destroy(link);
	link = NULL;

	send_report(uhid_fd, 7);
	sleep_ms(100);
	detached = read_count(skel);
	printf("detached: report counter = %llu\n", (unsigned long long)detached);

	event_fd = find_event_fd();
	if (event_fd < 0) {
		fprintf(stderr, "no evdev node for the virtual mouse\n");
		goto out;
	}
	send_report(uhid_fd, 9);
	if (wait_rel_x(event_fd, 1000)) {
		fprintf(stderr, "no REL_X event after detach - normal processing did not resume\n");
		goto out;
	}
	printf("evdev still delivers REL_X after detach\n");

	if (attached == 0 || detached != attached) {
		fprintf(stderr, "FAIL: counter did not move while attached, or moved after detach\n");
		goto out;
	}

	printf("PASS: attach -> observe -> detach -> normal processing\n");
	err = 0;
out:
	if (link)
		bpf_link__destroy(link);
	if (skel)
		observe_bpf__destroy(skel);
	if (event_fd >= 0)
		close(event_fd);
	if (uhid_fd >= 0) {
		struct uhid_event ev = { .type = UHID_DESTROY };

		write(uhid_fd, &ev, sizeof(ev));
		close(uhid_fd);
	}
	return err;
}
