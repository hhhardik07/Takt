#ifndef TAKT_IPC_H
#define TAKT_IPC_H

// Line-based text protocol over a Unix socket.
// Requests: "ATTACH <hid_id>", "DETACH <hid_id>", "LIST",
//           "CONFIG <hid_id> <x|y> key=value ..."
//   keys: offset, size, min, max, scale=<num>/<den>, invert, deadzone,
//         signed, relative, payload (payload is report-level).
//   A successful CONFIG enables the report for transformation.
// Replies:  "OK" | "OK <payload>" | "ERR <message>"
// Every line is newline-terminated and bounded by TAKT_IPC_MAX_LINE.
// Access policy (daemon side): root, or a member of the socket's group.

#define TAKT_IPC_MAX_LINE 256
#define TAKT_SOCKET_DEFAULT "/run/takt/takt.sock"

#endif
