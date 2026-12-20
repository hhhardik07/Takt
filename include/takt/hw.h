#ifndef TAKT_HW_H
#define TAKT_HW_H

// Hardware Controller (spec 7.6): a registry of device protocol adapters and
// the operations they support. Adapters only ever send bytes documented by a
// reference implementation; nothing here guesses a vendor protocol.

// Status of a hardware operation, per spec 7.6 ("structured status"):
// applied / sent-but-unverified / unsupported / failed.
enum takt_hw_status {
	TAKT_HW_APPLIED = 0,	// readback confirmed the effect
	TAKT_HW_SENT,		// written, not confirmed
	TAKT_HW_UNSUPPORTED,	// no adapter, or no such setting
	TAKT_HW_FAILED,		// transport or protocol error
};

// Settings a device may expose. Each is a bit in a capabilities mask.
enum takt_hw_setting {
	TAKT_HW_BATTERY = 1u << 0,	// read-only: percent 1..100
	TAKT_HW_DPI = 1u << 1,		// sensitivity presets
	TAKT_HW_POLLING = 1u << 2,	// polling rate (Hz)
};

// One known device + what its adapter can do and what is actually verified.
struct takt_hw_device {
	unsigned int vendor;
	unsigned int product;
	const char *name;
	unsigned int caps;		// mask of enum takt_hw_setting
	unsigned int verified;		// subset of caps proven on real hardware
	const char *protocol_ref;	// where the byte protocol came from
};

// Returns the adapter entry for a vid:pid, or NULL if unsupported.
const struct takt_hw_device *takt_hw_lookup(unsigned int vendor,
					    unsigned int product);

// Read the battery percent (Fantech 1ea7:0066/0064 over hidraw). Returns a
// status; *percent is valid only on TAKT_HW_APPLIED.
enum takt_hw_status takt_hw_battery(const char *hidraw_path, int *percent);

// Same, resolving the hidraw node from a HID system id.
enum takt_hw_status takt_hw_battery_id(int hid_id, int *percent);

// Set the DPI preset (SteelSeries Aerox 3 / TrueMove Core). Returns a status.
enum takt_hw_status takt_hw_set_dpi(const char *hidraw_path, int dpi);

// Set the polling rate in Hz (SteelSeries Aerox 3). Returns a status.
enum takt_hw_status takt_hw_set_polling(const char *hidraw_path, int hz);

// Encode a SteelSeries Aerox 3 DPI value to its on-the-wire byte (TrueMove
// Core sensor table). Exposed for unit testing; returns -1 if unsupported.
int takt_hw_encode_dpi(int dpi);

#endif
