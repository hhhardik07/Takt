#ifndef TAKT_IPC_H
#define TAKT_IPC_H

// Line-based text protocol over a Unix socket.
// Requests: "ATTACH <hid_id>", "DETACH <hid_id>", "LIST"
// Replies:  "OK" | "OK <payload>" | "ERR <message>"
// Every line is newline-terminated and bounded by TAKT_IPC_MAX_LINE.

#define TAKT_IPC_MAX_LINE 256
#define TAKT_SOCKET_DEFAULT "/run/takt/takt.sock"

#endif
