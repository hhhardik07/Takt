#ifndef TAKT_TRANSFORM_H
#define TAKT_TRANSFORM_H

// Lifecycle of one HID-BPF transform instance, shared by the PoC harness and
// the daemon. The skeleton type comes from the generated header.

#include "takt/bpf_config.h"
#include "mouse_transform.skel.h"

// Opens, loads and attaches a transform instance bound to hid_id.
// Returns the link, or NULL. *skel_out is set on success.
struct bpf_link *takt_transform_attach(struct mouse_transform_bpf **skel_out,
				      int hid_id,
				      const struct takt_report_cfg *cfg);

// Destroys the link first (detach), then the object. Both may be NULL.
void takt_transform_destroy(struct bpf_link *link,
			    struct mouse_transform_bpf *skel);

#endif
