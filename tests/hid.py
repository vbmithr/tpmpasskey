#!/usr/bin/env python3
"""Cancel and keepalive on a running tpmpasskey started without --approve-after."""
import os, select, struct, sys, time

fd = os.open(sys.argv[1], os.O_RDWR)


def send(cid, cmd, data=b""):
    report = struct.pack(">IBH", cid, 0x80 | cmd, len(data)) + data
    os.write(fd, b"\0" + report.ljust(64, b"\0"))


def receive(cid, timeout=2):
    """The next message on cid: (command, data). Single reports only."""
    end = time.monotonic() + timeout
    while select.select([fd], [], [], max(0, end - time.monotonic()))[0]:
        report = os.read(fd, 64)
        got, cmd, length = struct.unpack(">IBH", report[:7])
        if got == cid:
            return cmd & 0x7F, report[7 : 7 + length]
    raise SystemExit("no answer")


nonce = os.urandom(8)
send(0xFFFFFFFF, 0x06, nonce)
data = receive(0xFFFFFFFF)[1]
assert data[:8] == nonce
cid = struct.unpack(">I", data[8:12])[0]

send(cid, 0x10, b"\x0b")  # authenticatorSelection: waits for a touch
seen = []
start = time.monotonic()
while time.monotonic() - start < 1:
    cmd, data = receive(cid)
    assert cmd == 0x3B, f"answered without the user: {cmd:#x} {data.hex()}"
    seen.append(data[0])
assert len(seen) >= 7 and seen[-1] == 2, seen
print(f"ok: {len(seen)} keepalives in 1 s, user presence needed")

send(cid, 0x11)
cmd, data = receive(cid)
while cmd == 0x3B:
    cmd, data = receive(cid)
assert (cmd, data) == (0x10, b"\x2d"), (cmd, data)
print("ok: cancel answered with KEEPALIVE_CANCEL")
