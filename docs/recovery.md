# Recovery: stopping transforms when something goes wrong

Takt can change how a device's input is read. You must be able to stop that
without the affected device working, and without the daemon being healthy.

## What happens when things stop

Every transform is a HID-BPF link owned by the daemon. The kernel removes a
link when the process holding it goes away, for any reason. Verified on a
UHID virtual mouse (`bpftool struct_ops show` lists `hid_ops` while attached):

- `takt detach <id>`: the link is destroyed, the device returns to normal
  processing.
- Daemon stopped cleanly (SIGTERM or Ctrl-C): every link is detached, the
  socket file is removed, the daemon logs `taktd stopped`.
- Daemon killed with SIGKILL: the kernel releases the links. The socket file
  is left behind; the next daemon start replaces it.
- Device unplugged or unbound: the daemon drops the device on its next request
  and releases its link. A reconnect gets a new hid_id and starts with no
  config.

Only the first case needs the daemon to be alive. The other three work
without anyone doing anything.

## Steps, in order of escalation

1. Undo one device:

       takt detach <hid_id>

2. Stop the daemon (releases all links):

       pkill -TERM -x takt

3. Force it if it is hung (the kernel still releases the links):

       pkill -KILL -x takt

4. Confirm nothing is attached:

       bpftool struct_ops show

   An empty result, or no `hid_ops` entries, means no transform is active.
   Pass-through is the default, so a device with no link behaves normally.

5. Remove a stale socket left by a crash (optional; a new daemon replaces it):

       rm -f /run/takt/takt.sock

## Why this does not depend on the device

The CLI talks to the daemon over a Unix socket and the kernel releases links
on process exit. Neither path reads the device's input, so a broken transform
on a mouse does not block its own recovery. Keep a terminal open on another
device (or over SSH) before attaching anything to your main pointer.

## Limits

- Verified with virtual UHID devices on Linux 7.2. Real hardware unplug
  timing has not been tested yet.
- `takt links` shows what the daemon thinks is attached. After a SIGKILL it
  cannot be queried: use `bpftool struct_ops show` as the source of truth.
- Hardware writes (feature or output reports) are not part of this path yet;
  they will need their own rollback when Phase 6 lands.

## Testing

`tests/recovery_test.sh` runs the crash and removal cases against UHID
devices. It needs root and must run with no other `uhid_poc` process alive.
