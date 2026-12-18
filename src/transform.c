// Lifecycle of one HID-BPF transform instance.
#include <stdio.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "takt/transform.h"

struct bpf_link *takt_transform_attach(struct mouse_transform_bpf **skel_out,
				      int hid_id,
				      const struct takt_report_cfg *cfg)
{
	struct mouse_transform_bpf *skel;
	struct bpf_link *link;
	int *hid_id_field;
	size_t sz = 0;
	__u32 key = 0;

	skel = mouse_transform_bpf__open();
	if (!skel) {
		fprintf(stderr, "transform: open failed\n");
		return NULL;
	}
	// hid_id is the first member of struct hid_bpf_ops (asserted in the BPF
	// source), so it sits at offset 0 of the struct_ops initial value.
	hid_id_field = bpf_map__initial_value(skel->maps.hid_ops, &sz);
	if (!hid_id_field || sz < sizeof(int)) {
		fprintf(stderr, "transform: cannot access struct_ops initial value\n");
		goto err;
	}
	*hid_id_field = hid_id;
	if (mouse_transform_bpf__load(skel)) {
		fprintf(stderr, "transform: load failed\n");
		goto err;
	}
	if (bpf_map_update_elem(bpf_map__fd(skel->maps.report_cfg), &key, cfg,
			       BPF_ANY)) {
		perror("transform: config update");
		goto err;
	}
	link = bpf_map__attach_struct_ops(skel->maps.hid_ops);
	if (!link) {
		perror("transform: attach");
		goto err;
	}
	*skel_out = skel;
	return link;
err:
	mouse_transform_bpf__destroy(skel);
	return NULL;
}

void takt_transform_destroy(struct bpf_link *link,
			    struct mouse_transform_bpf *skel)
{
	if (link)
		bpf_link__destroy(link);
	if (skel)
		mouse_transform_bpf__destroy(skel);
}
