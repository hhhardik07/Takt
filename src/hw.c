// Hardware Controller implementation. Every byte sequence here is copied from
// a documented reference, never invented:
//   - Fantech 1ea7:0066/0064 battery: TaskbarVitals raigor.cpp (GPL-3.0),
//     verified on a Raigor III dongle; protocol doc at t20-battery.
//   - SteelSeries Aerox 3 DPI/polling: rivalcfg (MIT) devices/aerox3.py and
//     handlers/multidpi_range_choice.py.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "takt/hw.h"

#define HIDRAW_TIMEOUT_MS 1200

// --- device registry -------------------------------------------------------

static const struct takt_hw_device known[] = {
	{
		.vendor = 0x1ea7, .product = 0x0066,
		.name = "Fantech Raigor / 2.4G mouse (1EA7 receiver)",
		.caps = TAKT_HW_BATTERY,
		.verified = 0,	// battery protocol seen, offset differs; see note
		.protocol_ref = "TaskbarVitals raigor.cpp (GPL-3.0)",
	},
	{
		.vendor = 0x1ea7, .product = 0x0064,
		.name = "Fantech Raigor / 2.4G mouse (1EA7 receiver)",
		.caps = TAKT_HW_BATTERY,
		.verified = 0,
		.protocol_ref = "TaskbarVitals raigor.cpp (GPL-3.0)",
	},
	{
		.vendor = 0x1038, .product = 0x1836,
		.name = "SteelSeries Aerox 3",
		.caps = TAKT_HW_DPI | TAKT_HW_POLLING,
		.verified = 0,	// not yet tested on this machine
		.protocol_ref = "rivalcfg devices/aerox3.py (MIT)",
	},
};

const struct takt_hw_device *takt_hw_lookup(unsigned int vendor,
					    unsigned int product)
{
	size_t i;

	for (i = 0; i < sizeof(known) / sizeof(known[0]); i++)
		if (known[i].vendor == vendor && known[i].product == product)
			return &known[i];
	return NULL;
}

// --- hidraw transport ------------------------------------------------------

static int open_hidraw(const char *path)
{
	return open(path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
}

// --- Fantech battery -------------------------------------------------------

// Writes the status-page request, then reads the streamed 64-frame status
// page looking for the 0x94 chunk (b5 05 94 04 .. .. <level> ..) or a
// heartbeat (b5 67 .. .. .. .. <state> <level>).
// Resolve a HID system id (last field of 0003:VVVV:PPPP.NNNN) to its hidraw
// node, or NULL if there is none. Caller frees.
static char *hidraw_for_id(int hid_id)
{
	char path[64], target[PATH_MAX];
	char suffix[16];
	int n;

	snprintf(suffix, sizeof(suffix), ".%04X", hid_id);
	for (n = 0; n < 16; n++) {
		ssize_t l;

		snprintf(path, sizeof(path), "/sys/class/hidraw/hidraw%d/device", n);
		l = readlink(path, target, sizeof(target) - 1);
		if (l < 0)
			continue;
		target[l] = '\0';
		if (strstr(target, suffix)) {
			snprintf(path, sizeof(path), "/dev/hidraw%d", n);
			return strdup(path);
		}
	}
	return NULL;
}

enum takt_hw_status takt_hw_battery(const char *hidraw_path, int *percent)
{
	unsigned char req[8] = { 0xb5, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	unsigned char buf[8];
	struct pollfd pfd;
	int fd, n, deadline;

	fd = open_hidraw(hidraw_path);
	if (fd < 0)
		return TAKT_HW_FAILED;

	// drain stale input (non-blocking)
	while (read(fd, buf, sizeof(buf)) > 0)
		;

	if (write(fd, req, sizeof(req)) < 0) {
		close(fd);
		return TAKT_HW_FAILED;
	}

	pfd.fd = fd;
	pfd.events = POLLIN;
	deadline = HIDRAW_TIMEOUT_MS;
	while (deadline > 0) {
		if (poll(&pfd, 1, 50) <= 0) {
			deadline -= 50;
			continue;
		}
		n = read(fd, buf, sizeof(buf));
		if (n != 8)
			continue;
		if (buf[0] != 0xb5)
			continue;
		if (buf[1] == 0x05 && buf[2] == 0x94 && buf[3] == 0x04) {
			// Documented level byte is buf[6]. Some dongle firmware
			// streams this chunk with buf[6] == 0 and a nonzero value
			// elsewhere, but that offset is not documented, so we do not
			// guess it: report the documented byte or fail.
			if (buf[6] >= 1 && buf[6] <= 100) {
				*percent = buf[6];
				close(fd);
				return TAKT_HW_APPLIED;
			}
		} else if (buf[1] == 0x67 && buf[7] >= 1 && buf[7] <= 100) {
			*percent = buf[7];
			close(fd);
			return TAKT_HW_APPLIED;
		}
	}

	close(fd);
	return TAKT_HW_FAILED;
}

enum takt_hw_status takt_hw_battery_id(int hid_id, int *percent)
{
	char *path = hidraw_for_id(hid_id);
	enum takt_hw_status s;

	if (!path)
		return TAKT_HW_FAILED;
	s = takt_hw_battery(path, percent);
	free(path);
	return s;
}

// --- SteelSeries Aerox 3 ---------------------------------------------------

// TrueMove Core DPI table (rivalcfg devices/dpi/truemove_core.py).
static const struct { int dpi; unsigned char code; } dpi_table[] = {
	{ 200, 0x04 }, { 300, 0x06 }, { 400, 0x08 }, { 500, 0x0B },
	{ 600, 0x0D }, { 700, 0x0F }, { 800, 0x12 }, { 900, 0x14 },
	{ 1000, 0x16 }, { 1100, 0x19 }, { 1200, 0x1B }, { 1300, 0x1D },
	{ 1400, 0x20 }, { 1500, 0x22 }, { 1600, 0x24 }, { 1700, 0x27 },
	{ 1800, 0x29 }, { 1900, 0x2B }, { 2000, 0x2E }, { 2100, 0x30 },
	{ 2200, 0x32 }, { 2300, 0x34 }, { 2400, 0x37 }, { 2500, 0x39 },
	{ 2600, 0x3B }, { 2700, 0x3E }, { 2800, 0x40 }, { 2900, 0x42 },
	{ 3000, 0x45 }, { 3100, 0x47 }, { 3200, 0x49 }, { 3300, 0x4C },
	{ 3400, 0x4E }, { 3500, 0x50 }, { 3600, 0x53 }, { 3700, 0x55 },
	{ 3800, 0x57 }, { 3900, 0x5A }, { 4000, 0x5C }, { 4100, 0x5E },
	{ 4200, 0x61 }, { 4300, 0x63 }, { 4400, 0x65 }, { 4500, 0x68 },
	{ 4600, 0x6A }, { 4700, 0x6C }, { 4800, 0x6F }, { 4900, 0x71 },
	{ 5000, 0x73 }, { 5100, 0x76 }, { 5200, 0x78 }, { 5300, 0x7A },
	{ 5400, 0x7D }, { 5500, 0x7F }, { 5600, 0x81 }, { 5700, 0x84 },
	{ 5800, 0x86 }, { 5900, 0x88 }, { 6000, 0x8B }, { 6100, 0x8D },
	{ 6200, 0x8F }, { 6300, 0x92 }, { 6400, 0x94 }, { 6500, 0x96 },
	{ 6600, 0x99 }, { 6700, 0x9B }, { 6800, 0x9D }, { 6900, 0xA0 },
	{ 7000, 0xA2 }, { 7100, 0xA4 }, { 7200, 0xA7 }, { 7300, 0xA9 },
	{ 7400, 0xAB }, { 7500, 0xAD }, { 7600, 0xB0 }, { 7700, 0xB2 },
	{ 7800, 0xB4 }, { 7900, 0xB7 }, { 8000, 0xB9 }, { 8100, 0xBC },
	{ 8200, 0xBE }, { 8300, 0xC0 }, { 8400, 0xC3 }, { 8500, 0xC5 },
};

int takt_hw_encode_dpi(int dpi)
{
	size_t i;

	for (i = 0; i < sizeof(dpi_table) / sizeof(dpi_table[0]); i++)
		if (dpi_table[i].dpi == dpi)
			return dpi_table[i].code;
	return -1;
}

// Aerox 3 sensitivity: output report, command 0x2D, then the multidpi body.
// Body layout (rivalcfg handlers/multidpi_range_choice.py):
//   [count][selected_preset][dpi code]... with first_preset=1.
// Setting one preset of DPI d: count=1, selected=1, one dpi byte.
enum takt_hw_status takt_hw_set_dpi(const char *hidraw_path, int dpi)
{
	int code = takt_hw_encode_dpi(dpi);
	unsigned char out[4] = { 0x2d, 0x01, 0x01, 0x00 };
	int fd, n;

	if (code < 0)
		return TAKT_HW_UNSUPPORTED;
	out[3] = (unsigned char)code;
	fd = open_hidraw(hidraw_path);
	if (fd < 0)
		return TAKT_HW_FAILED;
	// hidraw output report: first byte is the report id (0x00 = unnumbered).
	// rivalcfg writes report_id + command + body.
	{
		unsigned char pkt[5] = { 0x00, out[0], out[1], out[2], out[3] };
		n = write(fd, pkt, sizeof(pkt));
	}
	close(fd);
	// No readback for DPI on this device: sent, not verified.
	return n == 5 ? TAKT_HW_SENT : TAKT_HW_FAILED;
}

// Aerox 3 polling rate: output report, command 0x2B, one choice byte.
// 125->0x04 250->0x03 500->0x02 1000->0x01 (rivalcfg aerox3.py).
enum takt_hw_status takt_hw_set_polling(const char *hidraw_path, int hz)
{
	unsigned char code;
	int fd, n;

	switch (hz) {
	case 125: code = 0x04; break;
	case 250: code = 0x03; break;
	case 500: code = 0x02; break;
	case 1000: code = 0x01; break;
	default: return TAKT_HW_UNSUPPORTED;
	}
	fd = open_hidraw(hidraw_path);
	if (fd < 0)
		return TAKT_HW_FAILED;
	{
		unsigned char pkt[3] = { 0x00, 0x2b, code };
		n = write(fd, pkt, sizeof(pkt));
	}
	close(fd);
	return n == 3 ? TAKT_HW_SENT : TAKT_HW_FAILED;
}
