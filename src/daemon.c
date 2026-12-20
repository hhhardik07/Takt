// takt daemon: owns HID-BPF links per device and answers CLI requests over a
// Unix socket. Runs privileged; the CLI is the unprivileged client.
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "takt/bpf_config.h"
#include "takt/descriptor.h"
#include "takt/hid.h"
#include "takt/ipc.h"
#include "takt/layout.h"
#include "takt/transform.h"

#define MAX_DEVICES 16
// Same sysfs root the CLI uses for enumeration (src/cli.c).
#define HID_SYSFS "/sys/bus/hid/devices"

struct device_link {
	int hid_id;
	struct mouse_transform_bpf *skel;
	struct bpf_link *link;
	struct takt_report_cfg cfg;
	char sysfs_path[PATH_MAX];	// the interface node; gone = unplugged
};

static struct device_link devices[MAX_DEVICES];
static int device_count;
static volatile sig_atomic_t stop_requested;

static void on_signal(int sig)
{
	(void)sig;
	stop_requested = 1;
}

static struct device_link *find_device(int hid_id)
{
	int i;

	for (i = 0; i < device_count; i++)
		if (devices[i].hid_id == hid_id)
			return &devices[i];
	return NULL;
}

// Removes devices whose sysfs node is gone (unplugged or unbound). Checked on
// every request and on every hotplug event, so no link outlives its device.
static void drop_removed_devices(void)
{
	int i = 0;

	while (i < device_count) {
		struct stat st;

		if (stat(devices[i].sysfs_path, &st) == 0) {
			i++;
			continue;
		}
		takt_transform_destroy(devices[i].link, devices[i].skel);
		devices[i] = devices[--device_count];
	}
}

static int attach_device(int hid_id)
{
	struct takt_report_cfg cfg = {};	// layout from the descriptor, pass-through
	struct mouse_transform_bpf *skel;
	struct bpf_link *link;
	struct hid_interface iface;
	struct takt_descriptor desc;
	const char *reason = NULL;
	unsigned char *raw;
	int len, err;

	if (hid_id < 0)
		return -EINVAL;
	drop_removed_devices();
	if (find_device(hid_id))
		return 0;		// idempotent
	if (device_count >= MAX_DEVICES)
		return -ENOSPC;
	if (hid_find(HID_SYSFS, hid_id, &iface))
		return -ENODEV;
	len = hid_read_descriptor(&iface, &raw);
	if (len < 0)
		return -EIO;
	err = takt_descriptor_parse(raw, (size_t)len, &desc);
	free(raw);
	if (err)
		return err;
	err = takt_layout_from_descriptor(&desc, &cfg, &reason);
	takt_descriptor_free(&desc);
	if (err) {
		fprintf(stderr, "attach %d: %s\n", hid_id, reason);
		return err;
	}
	link = takt_transform_attach(&skel, hid_id, &cfg);
	if (!link)
		return -EIO;
	devices[device_count].hid_id = hid_id;
	devices[device_count].skel = skel;
	devices[device_count].link = link;
	devices[device_count].cfg = cfg;
	snprintf(devices[device_count].sysfs_path,
		 sizeof(devices[device_count].sysfs_path), "%s",
		 iface.sysfs_path);
	device_count++;
	return 0;
}

static int detach_device(int hid_id)
{
	struct device_link *dev;

	drop_removed_devices();
	dev = find_device(hid_id);
	if (!dev)
		return -ENOENT;
	takt_transform_destroy(dev->link, dev->skel);
	*dev = devices[--device_count];	// order doesn't matter to clients
	return 0;
}

// Parses a decimal id; returns -1 on garbage.
static long parse_id(const char *s)
{
	char *end;
	long v = strtol(s, &end, 10);

	if (*end || end == s || v < 0)
		return -1;
	return v;
}

// Parses a signed decimal; returns 0 on success.
static int parse_long(const char *s, long *out)
{
	char *end;
	long v = strtol(s, &end, 10);

	if (*end || end == s)
		return -1;
	*out = v;
	return 0;
}

// Applies one "key=value" to a field config. Returns 0 or -EINVAL.
static int field_kv(struct takt_field_cfg *f, char *kv)
{
	char *value = strchr(kv, '=');
	long v;

	if (!value)
		return -EINVAL;
	*value++ = '\0';

	if (strcmp(kv, "scale") == 0) {
		char *slash = strchr(value, '/');

		if (slash)
			*slash = '\0';
		if (parse_long(value, &v) || v == 0)
			return -EINVAL;
		f->scale_num = (int)v;
		if (slash) {
			if (parse_long(slash + 1, &v) || v <= 0)
				return -EINVAL;
			f->scale_den = (int)v;
		} else {
			f->scale_den = 1;
		}
		return 0;
	}
	if (parse_long(value, &v))
		return -EINVAL;
	if (strcmp(kv, "offset") == 0)
		f->bit_offset = (unsigned int)v;
	else if (strcmp(kv, "size") == 0)
		f->bit_size = (unsigned int)v;
	else if (strcmp(kv, "min") == 0)
		f->logical_min = (int)v;
	else if (strcmp(kv, "max") == 0)
		f->logical_max = (int)v;
	else if (strcmp(kv, "invert") == 0)
		f->invert = v != 0;
	else if (strcmp(kv, "deadzone") == 0)
		f->dead_zone = (int)v;
	else if (strcmp(kv, "signed") == 0)
		f->is_signed = v != 0;
	else if (strcmp(kv, "relative") == 0)
		f->relative = v != 0;
	else
		return -EINVAL;
	return 0;
}

// "CONFIG <hid_id> <x|y> key=value ..." - updates the stored config and the
// live map of that device.
static void handle_config(char *args, char *reply, size_t reply_len)
{
	struct device_link *dev;
	struct takt_field_cfg *f;
	char *save = NULL, *tok;
	__u32 key = 0;
	long hid_id, v;

	tok = strtok_r(args, " ", &save);
	if (!tok || parse_long(tok, &hid_id))
		goto invalid;
	dev = find_device((int)hid_id);
	if (!dev) {
		snprintf(reply, reply_len, "ERR config no such device\n");
		return;
	}
	tok = strtok_r(NULL, " ", &save);
	if (!tok)
		goto invalid;
	if (strcmp(tok, "x") == 0)
		f = &dev->cfg.x;
	else if (strcmp(tok, "y") == 0)
		f = &dev->cfg.y;
	else
		goto invalid;
	while ((tok = strtok_r(NULL, " ", &save))) {
		if (strncmp(tok, "payload=", 8) == 0) {
			if (parse_long(tok + 8, &v) || v <= 0)
				goto invalid;
			dev->cfg.payload_size = (unsigned int)v;
		} else if (field_kv(f, tok)) {
			goto invalid;
		}
	}
	dev->cfg.supported = 1;
	if (bpf_map_update_elem(bpf_map__fd(dev->skel->maps.report_cfg), &key,
			       &dev->cfg, BPF_ANY)) {
		snprintf(reply, reply_len, "ERR config map update\n");
		return;
	}
	snprintf(reply, reply_len, "OK\n");
	return;
invalid:
	snprintf(reply, reply_len, "ERR config syntax\n");
}

static void handle_client(int fd)
{
	char line[TAKT_IPC_MAX_LINE];
	char reply[TAKT_IPC_MAX_LINE];
	ssize_t n;
	long hid_id;
	int err, i;
	size_t off;

	drop_removed_devices();	// every request sees only live devices
	n = read(fd, line, sizeof(line) - 1);
	if (n <= 0)
		return;
	line[n] = '\0';
	line[strcspn(line, "\r\n")] = '\0';

	if (strncmp(line, "ATTACH ", 7) == 0) {
		hid_id = parse_id(line + 7);
		err = hid_id < 0 ? -EINVAL : attach_device((int)hid_id);
		snprintf(reply, sizeof(reply), err ? "ERR attach %d\n" : "OK\n", err);
	} else if (strncmp(line, "DETACH ", 7) == 0) {
		hid_id = parse_id(line + 7);
		err = hid_id < 0 ? -EINVAL : detach_device((int)hid_id);
		snprintf(reply, sizeof(reply), err ? "ERR detach %d\n" : "OK\n", err);
	} else if (strncmp(line, "CONFIG ", 7) == 0) {
		handle_config(line + 7, reply, sizeof(reply));
	} else if (strcmp(line, "LIST") == 0) {
		off = snprintf(reply, sizeof(reply), "OK");
		for (i = 0; i < device_count && off < sizeof(reply); i++)
			off += snprintf(reply + off, sizeof(reply) - off, " %d",
					devices[i].hid_id);
		snprintf(reply + off, sizeof(reply) - off, "\n");
	} else {
		snprintf(reply, sizeof(reply), "ERR unknown command\n");
	}
	write(fd, reply, strlen(reply));
}

static int socket_open(const char *path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char dir[sizeof(addr.sun_path)];
	char *slash;
	int fd;

	if (strlen(path) >= sizeof(addr.sun_path)) {
		fprintf(stderr, "socket path too long\n");
		return -1;
	}
	snprintf(dir, sizeof(dir), "%s", path);
	slash = strrchr(dir, '/');
	if (slash && slash != dir) {
		*slash = '\0';
		if (mkdir(dir, 0755) && errno != EEXIST) {
			perror("mkdir socket dir");
			return -1;
		}
	}
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		perror("socket");
		return -1;
	}
	strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
	unlink(path);
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
	    listen(fd, 8)) {
		perror("bind/listen");
		close(fd);
		return -1;
	}
	chmod(path, 0660);
	return fd;
}

// Entry point for `takt daemon [--socket PATH]` (declared in src/cli.c).
int cmd_daemon(int argc, char **argv)
{
	const char *socket_path = getenv("TAKT_SOCKET");
	struct sigaction sa = { .sa_handler = on_signal };
	struct stat st;
	gid_t socket_gid = 0;
	int listen_fd, i;

	if (!socket_path)
		socket_path = TAKT_SOCKET_DEFAULT;
	for (i = 2; i + 1 < argc; i++)
		if (strcmp(argv[i], "--socket") == 0)
			socket_path = argv[i + 1];

	listen_fd = socket_open(socket_path);
	if (listen_fd < 0)
		return 1;
	if (stat(socket_path, &st) == 0)
		socket_gid = st.st_gid;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	fprintf(stderr, "taktd listening on %s\n", socket_path);

	while (!stop_requested) {
		struct pollfd pfd = { .fd = listen_fd, .events = POLLIN };
		struct ucred cred;
		socklen_t len = sizeof(cred);
		int client_fd;

		if (poll(&pfd, 1, -1) < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}
		client_fd = accept(listen_fd, NULL, NULL);
		if (client_fd < 0) {
			if (errno == EINTR)
				continue;
			perror("accept");
			break;
		}
		// Access policy: root, or a member of the socket's group.
		if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) ||
		    !(cred.uid == 0 || cred.gid == socket_gid)) {
			write(client_fd, "ERR permission denied\n", 22);
			close(client_fd);
			continue;
		}
		fprintf(stderr, "client pid %d uid %d\n", cred.pid, cred.uid);
		handle_client(client_fd);
		close(client_fd);
	}

	while (device_count > 0)
		detach_device(devices[0].hid_id);
	close(listen_fd);
	unlink(socket_path);
	fprintf(stderr, "taktd stopped\n");
	return 0;
}
