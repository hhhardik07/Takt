#ifndef TAKT_LAYOUT_H
#define TAKT_LAYOUT_H

#include "takt/bpf_config.h"
#include "takt/descriptor.h"

// Derives the X/Y field layout the BPF transform needs from a parsed
// descriptor. Leaves cfg->supported at 0: the transform stays pass-through
// until a CONFIG enables it. On success returns 0. On an unsupported layout
// returns -ENOTSUP with *reason set to a static message, and cfg is zeroed.
int takt_layout_from_descriptor(const struct takt_descriptor *d,
				struct takt_report_cfg *cfg, const char **reason);

#endif
