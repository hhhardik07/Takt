// Unit test for HID discovery against a fake sysfs tree.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "takt/hid.h"

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

static void write_file(const char *dir, const char *name, const void *data,
		       size_t len)
{
	char path[PATH_MAX];
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	f = fopen(path, "wb");
	if (!f) {
		perror(path);
		exit(2);
	}
	fwrite(data, 1, len, f);
	fclose(f);
}

static void make_device(const char *root, const char *entry, const char *name,
			const unsigned char *desc, size_t desc_len)
{
	char dir[PATH_MAX], uevent[256];

	snprintf(dir, sizeof(dir), "%s/%s", root, entry);
	if (mkdir(dir, 0755)) {
		perror(dir);
		exit(2);
	}
	snprintf(uevent, sizeof(uevent),
		 "HID_ID=0003:00001209:00000001\nHID_NAME=%s\n", name);
	write_file(dir, "uevent", uevent, strlen(uevent));
	if (desc)
		write_file(dir, "report_descriptor", desc, desc_len);
}

int main(void)
{
	static const unsigned char desc[] = { 0x05, 0x01, 0x09, 0x02, 0xA1, 0x01 };
	char root[] = "/tmp/takt-test-XXXXXX";
	struct hid_interface *list, found;
	unsigned char *read_back;
	int n, len;

	if (!mkdtemp(root)) {
		perror("mkdtemp");
		return 2;
	}
	make_device(root, "0003:1209:0001.0005", "Fake Mouse", desc, sizeof(desc));
	make_device(root, "0003:1209:0001.0003", "Fake Keyboard", desc, sizeof(desc));
	make_device(root, "0003:1209:0001.000D", "Hex Id Mouse", desc, sizeof(desc));
	make_device(root, "not-a-device", "", NULL, 0);

	n = hid_list(root, &list);
	CHECK(n == 3);
	if (n == 3) {
		CHECK(list[0].id == 3);			// sorted by id
		CHECK(list[1].id == 5);
		CHECK(list[2].id == 13);			// .000D is hex, not decimal
		CHECK(strcmp(list[2].name, "Hex Id Mouse") == 0);
		CHECK(strcmp(list[1].name, "Fake Mouse") == 0);
		CHECK(list[1].vendor == 0x1209);
		CHECK(list[1].product == 0x0001);
		CHECK(list[1].bus == 0x0003);
		free(list);
	}

	CHECK(hid_find(root, 5, &found) == 0);
	CHECK(strcmp(found.name, "Fake Mouse") == 0);
	CHECK(hid_find(root, 42, &found) == -ENODEV);

	len = hid_read_descriptor(&found, &read_back);
	CHECK(len == (int)sizeof(desc));
	if (len == (int)sizeof(desc)) {
		CHECK(memcmp(read_back, desc, sizeof(desc)) == 0);
		free(read_back);
	}

	// descriptor missing on a device that has none
	make_device(root, "0003:1209:0001.0009", "No Descriptor", NULL, 0);
	CHECK(hid_find(root, 9, &found) == 0);
	CHECK(hid_read_descriptor(&found, &read_back) == -1);

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all checks passed\n");
	// Fixture files stay in the temp dir; tests run in the scratch TMPDIR.
	return 0;
}
