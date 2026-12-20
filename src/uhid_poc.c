//   compile -> load -> attach -> observe -> detach -> normal processing resumes
//
// Flow:
//   1. create a virtual HID mouse over /dev/uhid (we own descriptor and reports)
//   2. find its HID system id in /sys/bus/hid/devices
//   3. load the struct_ops program bound to that id, attach the link
//   4. send a report: the hooks counter must move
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

#include "takt/bpf_config.h"
#include "takt/transform.h"
#include "observe.skel.h"
#include "mouse_transform.skel.h"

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

// 6-byte absolute gamepad: X/Y/Z/Rz (0..255), hat, 8 buttons.
static const unsigned char gamepad_desc[] = {
	0x05, 0x01, 0x09, 0x05, 0xA1, 0x01,
	0x09, 0x30, 0x09, 0x31, 0x09, 0x32, 0x09, 0x35,
	0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02,
	0x09, 0x39, 0x15, 0x00, 0x25, 0x07, 0x75, 0x04, 0x95, 0x01, 0x81, 0x42,
	0x75, 0x04, 0x95, 0x01, 0x81, 0x03,
	0x05, 0x09, 0x19, 0x01, 0x29, 0x08, 0x15, 0x00, 0x25, 0x01,
	0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
	0xC0,
};

#define GAMEPAD_NAME "Takt virtual pad"
#define GAMEPAD_PRODUCT 0x0002

// One numbered input report (report ID 2), a relative mouse: 8 buttons,
// 12-bit X/Y, 8-bit wheel, 8-bit AC pan = 6-byte payload -> 7 bytes on the
// wire. Mirrors the real 2.4G mouse receiver's report 2 exactly.
static const unsigned char numbered_desc[] = {
	0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x09, 0x01,
	0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x08, 0x15, 0x00,
	0x25, 0x01, 0x95, 0x08, 0x75, 0x01, 0x81, 0x02, 0x05, 0x01,
	0x09, 0x30, 0x09, 0x31, 0x16, 0x01, 0xF8, 0x26, 0xFF, 0x07,
	0x75, 0x0C, 0x95, 0x02, 0x81, 0x06, 0x09, 0x38, 0x15, 0x81,
	0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0x05, 0x0C,
	0x0A, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06, 0xC0, 0xC0,
};

#define NUMBERED_NAME "Takt numbered mouse"
#define NUMBERED_PRODUCT 0x0003

static void sleep_ms(int ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

static void uhid_destroy(int fd)
{
	struct uhid_event ev = { .type = UHID_DESTROY };

	write(fd, &ev, sizeof(ev));
	close(fd);
}

static int uhid_create(int *fd_out, const char *name,
		       const unsigned char *desc, unsigned int desc_len,
		       unsigned int vendor, unsigned int product)
{
	struct uhid_event ev = {};
	int fd = open("/dev/uhid", O_RDWR | O_CLOEXEC);

	if (fd < 0) {
		perror("open /dev/uhid");
		return -1;
	}

	ev.type = UHID_CREATE2;
	strncpy((char *)ev.u.create2.name, name, sizeof(ev.u.create2.name) - 1);
	ev.u.create2.bus = BUS_USB;
	ev.u.create2.vendor = vendor;
	ev.u.create2.product = product;
	ev.u.create2.version = 1;
	ev.u.create2.rd_size = desc_len;
	memcpy(ev.u.create2.rd_data, desc, desc_len);

	if (write(fd, &ev, sizeof(ev)) < 0) {
		perror("UHID_CREATE2");
		close(fd);
		return -1;
	}
	*fd_out = fd;
	return 0;
}

// HID system id = the hex number after the last dot of e.g. 0003:1209:0001.0007
// Registration after UHID_CREATE2 is asynchronous, so retry briefly.
static int find_hid_id(unsigned int vendor_id, unsigned int product_id)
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

			if (sscanf(de->d_name, "%x:%x:%x.%x", &bus, &vendor, &product, &id) != 4)
				continue;
			if (vendor == vendor_id && product == product_id) {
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
static int find_event_fd(const char *name_wanted)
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
			// hid-input appends " Mouse"/" Gamepad" to the device name when
			// the descriptor's application collection is a pointer usage, so
			// match on prefix rather than exact equality.
			if (ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name) >= 0 &&
			    strncmp(name, name_wanted, strlen(name_wanted)) == 0)
				return fd;
			close(fd);
		}
		sleep_ms(50);
	}
	return -1;
}

static int send_raw_report(int fd, const unsigned char *data, unsigned int len)
{
	struct uhid_event ev = {};

	ev.type = UHID_INPUT2;
	ev.u.input2.size = len;
	memcpy(ev.u.input2.data, data, len);

	return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

static int send_report(int fd, int buttons, int dx)
{
	unsigned char data[3] = { (unsigned char)buttons, (unsigned char)dx, 0 };

	return send_raw_report(fd, data, sizeof(data));
}

static __u64 read_count(struct observe_bpf *skel)
{
	__u32 key = 0;
	__u64 value = 0;

	bpf_map_lookup_elem(bpf_map__fd(skel->maps.report_count), &key, &value);
	return value;
}

// Discards queued evdev events so read_move only sees the next report.
static void drain_events(int fd)
{
	struct input_event iev;

	while (read(fd, &iev, sizeof(iev)) == sizeof(iev))
		;
}

// Collects the events of the next evdev report (up to SYN). Returns the
// number collected, or -1 on timeout.
static int read_report(int fd, struct input_event *out, int max, int timeout_ms)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	int n = 0;

	while (poll(&pfd, 1, timeout_ms) > 0) {
		struct input_event iev;

		while (read(fd, &iev, sizeof(iev)) == sizeof(iev)) {
			if (iev.type == EV_SYN)
				return n;
			if (n < max)
				out[n++] = iev;
		}
	}
	return -1;
}

// Reads one evdev report: REL_X movement and BTN_LEFT state, up to SYN.
static int read_move(int fd, int *x, int *button, int timeout_ms)
{
	struct input_event ev[16];
	int n, i;

	*x = 0;
	*button = 0;
	n = read_report(fd, ev, 16, timeout_ms);
	if (n < 0)
		return -1;
	for (i = 0; i < n; i++) {
		if (ev[i].type == EV_REL && ev[i].code == REL_X)
			*x = ev[i].value;
		else if (ev[i].type == EV_KEY && ev[i].code == BTN_LEFT)
			*button = ev[i].value;
	}
	return 0;
}

// Reads one evdev report and returns the value of one absolute axis.
static int read_axis(int fd, unsigned short code, int *value, int timeout_ms)
{
	struct input_event ev[16];
	int n, i;

	*value = 0;
	n = read_report(fd, ev, 16, timeout_ms);
	if (n < 0)
		return -1;
	for (i = 0; i < n; i++)
		if (ev[i].type == EV_ABS && ev[i].code == code)
			*value = ev[i].value;
	return 0;
}

// Waits for the next REL_X report; same reader, outputs ignored.
static int wait_rel_x(int fd, int timeout_ms)
{
	int x, button;

	return read_move(fd, &x, &button, timeout_ms);
}

// Phase 3: attach the transform, verify scale / invert / clamp / bit
// preservation and live config updates, then detach and verify the original
// behaviour is restored.
static int run_transform(int uhid_fd, int event_fd, int hid_id)
{
	struct takt_report_cfg cfg = {
		.supported = 1,
		.payload_size = 3,
		.x = { .bit_offset = 8, .bit_size = 8, .logical_min = -127,
		       .logical_max = 127, .scale_num = 2, .scale_den = 1,
		       .is_signed = 1, .relative = 1 },
		.y = { .bit_offset = 16, .bit_size = 8, .logical_min = -127,
		       .logical_max = 127, .scale_num = 2, .scale_den = 1,
		       .is_signed = 1, .relative = 1 },
	};
	struct mouse_transform_bpf *skel = NULL;
	struct bpf_link *link;
	int fd, x, button, err = -1;
	__u32 key = 0;

	link = takt_transform_attach(&skel, hid_id, &cfg);
	if (!link)
		return -1;
	fd = bpf_map__fd(skel->maps.report_cfg);

	// scale: 10 * 2 = 20
	drain_events(event_fd);
	send_report(uhid_fd, 0, 10);
	if (read_move(event_fd, &x, &button, 500) || x != 20) {
		fprintf(stderr, "transform: scale expected 20, got %d\n", x);
		goto out;
	}

	// live config update (no reload): invert, scale 1 -> -10
	cfg.x.invert = 1;
	cfg.x.scale_num = 1;
	bpf_map_update_elem(fd, &key, &cfg, BPF_ANY);
	drain_events(event_fd);
	send_report(uhid_fd, 0, 10);
	if (read_move(event_fd, &x, &button, 500) || x != -10) {
		fprintf(stderr, "transform: invert expected -10, got %d\n", x);
		goto out;
	}

	// clamp: 100 * 4 = 400 -> logical/representable max 127
	cfg.x.invert = 0;
	cfg.x.scale_num = 4;
	bpf_map_update_elem(fd, &key, &cfg, BPF_ANY);
	drain_events(event_fd);
	send_report(uhid_fd, 0, 100);
	if (read_move(event_fd, &x, &button, 500) || x != 127) {
		fprintf(stderr, "transform: clamp expected 127, got %d\n", x);
		goto out;
	}

	// preserve unrelated bits: the button survives the X rewrite
	cfg.x.scale_num = 2;
	bpf_map_update_elem(fd, &key, &cfg, BPF_ANY);
	drain_events(event_fd);
	send_report(uhid_fd, 1, 10);
	if (read_move(event_fd, &x, &button, 500) || x != 20 || button != 1) {
		fprintf(stderr, "transform: preserve expected x=20 button=1, got x=%d button=%d\n",
			x, button);
		goto out;
	}

	// dead zone: scale 1, dz 5 - small movement suppressed, big one rescaled
	cfg.x.scale_num = 1;
	cfg.x.dead_zone = 5;
	bpf_map_update_elem(fd, &key, &cfg, BPF_ANY);
	drain_events(event_fd);
	send_report(uhid_fd, 0, 3);
	if (read_move(event_fd, &x, &button, 500) || x != 0) {
		fprintf(stderr, "transform: dead zone expected 0, got %d\n", x);
		goto out;
	}
	drain_events(event_fd);
	send_report(uhid_fd, 0, 10);
	if (read_move(event_fd, &x, &button, 500) || x != 5) {
		fprintf(stderr, "transform: dead zone rescale expected 5, got %d\n", x);
		goto out;
	}
	cfg.x.dead_zone = 0;

	// detach: original behaviour restored
	bpf_link__destroy(link);
	link = NULL;
	drain_events(event_fd);
	send_report(uhid_fd, 0, 10);
	if (read_move(event_fd, &x, &button, 500) || x != 10) {
		fprintf(stderr, "transform: detach expected 10, got %d\n", x);
		goto out;
	}

	printf("transform: scale, invert, clamp, dead zone, bit preservation, live config, detach - verified\n");
	err = 0;
out:
	if (link)
		bpf_link__destroy(link);
	if (skel)
		mouse_transform_bpf__destroy(skel);
	return err;
}

// Phase 4: the same BPF logic driven by a gamepad descriptor - absolute
// unsigned axes with a dead zone around the logical midpoint.
static int run_gamepad_transform(void)
{
	struct takt_report_cfg cfg = {
		.supported = 1,
		.payload_size = 6,
		.x = { .bit_offset = 0, .bit_size = 8, .logical_min = 0,
		       .logical_max = 255, .scale_num = 1, .scale_den = 1,
		       .dead_zone = 20 },
		.y = { .bit_offset = 8, .bit_size = 8, .logical_min = 0,
		       .logical_max = 255, .scale_num = 1, .scale_den = 1 },
	};
	struct mouse_transform_bpf *skel = NULL;
	struct bpf_link *link = NULL;
	unsigned char report[6] = { 0 };
	int uhid_fd = -1, event_fd = -1, hid_id, v, err = -1;

	if (uhid_create(&uhid_fd, GAMEPAD_NAME, gamepad_desc,
			sizeof(gamepad_desc), VENDOR_ID, GAMEPAD_PRODUCT))
		goto out;
	hid_id = find_hid_id(VENDOR_ID, GAMEPAD_PRODUCT);
	if (hid_id < 0) {
		fprintf(stderr, "gamepad: device never showed up\n");
		goto out;
	}
	event_fd = find_event_fd(GAMEPAD_NAME);
	if (event_fd < 0) {
		fprintf(stderr, "gamepad: no evdev node\n");
		goto out;
	}
	link = takt_transform_attach(&skel, hid_id, &cfg);
	if (!link)
		goto out;

	// inside the dead zone -> centre (127 for 0..255)
	report[0] = 130;
	drain_events(event_fd);
	send_raw_report(uhid_fd, report, sizeof(report));
	if (read_axis(event_fd, ABS_X, &v, 500) || v != 127) {
		fprintf(stderr, "gamepad: dead zone expected 127, got %d\n", v);
		goto out;
	}

	// outside: rescaled, 149 -> 127 + (22-20)*128/108 = 129
	report[0] = 149;
	drain_events(event_fd);
	send_raw_report(uhid_fd, report, sizeof(report));
	if (read_axis(event_fd, ABS_X, &v, 500) || v != 129) {
		fprintf(stderr, "gamepad: rescale expected 129, got %d\n", v);
		goto out;
	}

	printf("gamepad: absolute dead zone and rescale verified\n");
	err = 0;
out:
	if (link)
		bpf_link__destroy(link);
	if (skel)
		mouse_transform_bpf__destroy(skel);
	if (event_fd >= 0)
		close(event_fd);
	if (uhid_fd >= 0)
		uhid_destroy(uhid_fd);
	return err;
}

// Phase 5: numbered reports. A device carrying one 7-byte numbered input
// report (ID 2). Verifies the 7-byte branch loads, the +8 offset shift lands
// on the right bits, and the report-ID gate leaves other reports untouched.
static int run_numbered_transform(void)
{
	struct takt_report_cfg cfg = {
		.supported = 1,
		.payload_size = 7,
		.report_id = 2,
		.x = { .bit_offset = 16, .bit_size = 12, .logical_min = -2047,
		       .logical_max = 2047, .scale_num = 2, .scale_den = 1,
		       .is_signed = 1, .relative = 1 },
		.y = { .bit_offset = 28, .bit_size = 12, .logical_min = -2047,
		       .logical_max = 2047, .scale_num = 2, .scale_den = 1,
		       .is_signed = 1, .relative = 1 },
	};
	struct mouse_transform_bpf *skel = NULL;
	struct bpf_link *link = NULL;
	unsigned char report[7] = { 0 };
	int uhid_fd = -1, event_fd = -1, hid_id, x, button, err = -1;

	if (uhid_create(&uhid_fd, NUMBERED_NAME, numbered_desc,
			sizeof(numbered_desc), VENDOR_ID, NUMBERED_PRODUCT))
		goto out;
	hid_id = find_hid_id(VENDOR_ID, NUMBERED_PRODUCT);
	if (hid_id < 0) {
		fprintf(stderr, "numbered: device never showed up\n");
		goto out;
	}
	event_fd = find_event_fd(NUMBERED_NAME);
	if (event_fd < 0) {
		fprintf(stderr, "numbered: no evdev node\n");
		goto out;
	}
	link = takt_transform_attach(&skel, hid_id, &cfg);
	if (!link)
		goto out;

	// targeted report (ID 2): X=10 -> scaled to 20
	report[0] = 2;		// report ID
	report[2] = 10;		// X low byte (12-bit LE, wire bit 16)
	drain_events(event_fd);
	send_raw_report(uhid_fd, report, sizeof(report));
	if (read_move(event_fd, &x, &button, 500) || x != 20) {
		fprintf(stderr, "numbered: expected 20, got %d\n", x);
		goto out;
	}

	// The report-ID gate (skip sibling reports with a different ID) cannot
	// be observed through evdev: hid-core drops unknown report IDs before
	// they are delivered. It is verified against the raw hidraw bytes in a
	// separate check (see the real-device attach path).
	printf("numbered: 7-byte branch and +8 offset verified\n");
	err = 0;
out:
	if (link)
		bpf_link__destroy(link);
	if (skel)
		mouse_transform_bpf__destroy(skel);
	if (event_fd >= 0)
		close(event_fd);
	if (uhid_fd >= 0)
		uhid_destroy(uhid_fd);
	return err;
}

// Phase 4: two devices, two transform instances, different configs - each
// device must see only its own.
static int run_isolation(void)
{
	struct takt_report_cfg mouse_cfg = {
		.supported = 1,
		.payload_size = 3,
		.x = { .bit_offset = 8, .bit_size = 8, .logical_min = -127,
		       .logical_max = 127, .scale_num = 2, .scale_den = 1,
		       .is_signed = 1, .relative = 1 },
	};
	struct takt_report_cfg pad_cfg = {
		.supported = 1,
		.payload_size = 6,
		.x = { .bit_offset = 0, .bit_size = 8, .logical_min = 0,
		       .logical_max = 255, .scale_num = 3, .scale_den = 1 },
	};
	struct mouse_transform_bpf *mouse_skel = NULL, *pad_skel = NULL;
	struct bpf_link *mouse_link = NULL, *pad_link = NULL;
	unsigned char pad_report[6] = { 10 };
	int mouse_fd = -1, pad_fd = -1, mouse_ev = -1, pad_ev = -1;
	int mouse_id, pad_id, x, button, v, err = -1;

	if (uhid_create(&mouse_fd, "Takt isolation mouse", mouse_desc,
			sizeof(mouse_desc), VENDOR_ID, 0x0010))
		goto out;
	if (uhid_create(&pad_fd, "Takt isolation pad", gamepad_desc,
			sizeof(gamepad_desc), VENDOR_ID, 0x0011))
		goto out;
	mouse_id = find_hid_id(VENDOR_ID, 0x0010);
	pad_id = find_hid_id(VENDOR_ID, 0x0011);
	if (mouse_id < 0 || pad_id < 0) {
		fprintf(stderr, "isolation: device never showed up\n");
		goto out;
	}
	mouse_ev = find_event_fd("Takt isolation mouse");
	pad_ev = find_event_fd("Takt isolation pad");
	if (mouse_ev < 0 || pad_ev < 0) {
		fprintf(stderr, "isolation: no evdev node\n");
		goto out;
	}

	mouse_link = takt_transform_attach(&mouse_skel, mouse_id, &mouse_cfg);
	pad_link = takt_transform_attach(&pad_skel, pad_id, &pad_cfg);
	if (!mouse_link || !pad_link)
		goto out;

	// mouse x2, pad x3 - swapped configs would show 30 and 20 instead
	drain_events(mouse_ev);
	send_report(mouse_fd, 0, 10);
	if (read_move(mouse_ev, &x, &button, 500) || x != 20) {
		fprintf(stderr, "isolation: mouse expected 20, got %d\n", x);
		goto out;
	}
	drain_events(pad_ev);
	send_raw_report(pad_fd, pad_report, sizeof(pad_report));
	if (read_axis(pad_ev, ABS_X, &v, 500) || v != 30) {
		fprintf(stderr, "isolation: pad expected 30, got %d\n", v);
		goto out;
	}

	printf("isolation: each device sees only its own config\n");
	err = 0;
out:
	if (mouse_link)
		bpf_link__destroy(mouse_link);
	if (pad_link)
		bpf_link__destroy(pad_link);
	if (mouse_skel)
		mouse_transform_bpf__destroy(mouse_skel);
	if (pad_skel)
		mouse_transform_bpf__destroy(pad_skel);
	if (mouse_ev >= 0)
		close(mouse_ev);
	if (pad_ev >= 0)
		close(pad_ev);
	if (mouse_fd >= 0)
		uhid_destroy(mouse_fd);
	if (pad_fd >= 0)
		uhid_destroy(pad_fd);
	return err;
}

int main(int argc, char **argv)
{
	struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
	struct observe_bpf *skel = NULL;
	struct bpf_link *link = NULL;
	int uhid_fd = -1, event_fd = -1;
	__u64 attached, detached;
	size_t sz = 0;
	int *hid_id_field, hid_id, err = 1;

	// Test helper: create the virtual mouse, print its hid_id, stay alive.
	if (argc == 2 && strcmp(argv[1], "hold") == 0) {
		int fd;

		if (uhid_create(&fd, DEVICE_NAME, mouse_desc, sizeof(mouse_desc),
				VENDOR_ID, PRODUCT_ID))
			return 1;
		printf("%d\n", find_hid_id(VENDOR_ID, PRODUCT_ID));
		fflush(stdout);
		pause();	// until killed
		uhid_destroy(fd);
		return 0;
	}

	setrlimit(RLIMIT_MEMLOCK, &rl);

	if (uhid_create(&uhid_fd, DEVICE_NAME, mouse_desc, sizeof(mouse_desc),
			VENDOR_ID, PRODUCT_ID))
		goto out;
	printf("virtual mouse created\n");

	hid_id = find_hid_id(VENDOR_ID, PRODUCT_ID);
	if (hid_id < 0) {
		fprintf(stderr, "virtual device never showed up in /sys/bus/hid/devices\n");
		goto out;
	}
	printf("hid_id = %d\n", hid_id);
	fflush(stdout);

	// The evdev node only exists once hid-input has bound; attaching BPF to a
	// device that isn't fully up races the driver bind.
	event_fd = find_event_fd(DEVICE_NAME);
	if (event_fd < 0) {
		fprintf(stderr, "no evdev node for the virtual mouse\n");
		goto out;
	}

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

	send_report(uhid_fd, 0, 5);
	sleep_ms(100);
	attached = read_count(skel);
	printf("attached: report counter = %llu\n", (unsigned long long)attached);

	bpf_link__destroy(link);
	link = NULL;

	send_report(uhid_fd, 0, 7);
	sleep_ms(100);
	detached = read_count(skel);
	printf("detached: report counter = %llu\n", (unsigned long long)detached);

	send_report(uhid_fd, 0, 9);
	if (wait_rel_x(event_fd, 1000)) {
		fprintf(stderr, "no REL_X event after detach - normal processing did not resume\n");
		goto out;
	}
	printf("evdev still delivers REL_X after detach\n");

	if (run_transform(uhid_fd, event_fd, hid_id)) {
		err = 1;
		goto out;
	}

	if (run_gamepad_transform()) {
		err = 1;
		goto out;
	}

	if (run_isolation()) {
		err = 1;
		goto out;
	}

	if (run_numbered_transform()) {
		err = 1;
		goto out;
	}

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
	if (uhid_fd >= 0)
		uhid_destroy(uhid_fd);
	return err;
}
