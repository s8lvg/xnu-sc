# lldb script: dump per-chunk state of a 4MB bin-224 magazine.
# For each 16KB chunk, report:
#   - first 64 bytes (hex + ascii) so we can see if it's our SDS pattern,
#     redis-internal data, or something else
#   - fraction of zero bytes (a chunk that's mostly zeros is either
#     compressed-out-and-decompressed-as-blank or a fully-zero filler)
#   - whether the marker is present anywhere in the chunk
#
# Also: optionally dump the entire chunk to disk for offline WKdm software
# prediction. Enable with `dump_magazine 0xADDR /tmp/dump.dir`.

import os
import lldb


def dump_magazine(debugger, command, exe_ctx, result, internal_dict):
    parts = command.strip().split()
    if not parts:
        result.SetError("usage: dump_magazine <hex_addr> [output_dir] [marker]")
        return
    base = int(parts[0], 16)
    out_dir = parts[1] if len(parts) > 1 else None
    marker = parts[2].encode() if len(parts) > 2 else None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    process = exe_ctx.GetProcess()
    if not process or not process.IsValid():
        target = debugger.GetSelectedTarget()
        process = target.GetProcess() if target else None
    if not process or not process.IsValid():
        result.SetError("no process")
        return

    chunk_size = 16 * 1024
    n_chunks = (4 * 1024 * 1024) // chunk_size

    err = lldb.SBError()
    interesting = 0
    for i in range(n_chunks):
        addr = base + i * chunk_size
        data = process.ReadMemory(addr, chunk_size, err)
        if err.Fail():
            continue
        zeros = data.count(b"\x00")
        zero_frac = zeros / chunk_size
        has_marker = (marker and marker in data) if marker else False
        if zero_frac >= 0.999 and not has_marker:
            continue  # uninteresting (likely compressed-to-zero or unused)
        interesting += 1
        head = data[:64]
        hex_bytes = " ".join(f"{b:02x}" for b in head[:32])
        ascii_bytes = "".join(chr(b) if 32 <= b < 127 else "." for b in head[:32])
        flag = "  <- HAS MARKER" if has_marker else ""
        result.AppendMessage(
            f"chunk[{i:3d}] 0x{addr:x} zero={zero_frac*100:5.1f}%  "
            f"{hex_bytes}  |{ascii_bytes}|{flag}"
        )
        if out_dir:
            with open(os.path.join(out_dir, f"chunk_{i:03d}.bin"), "wb") as f:
                f.write(data)
    result.AppendMessage(
        f"summary: {interesting} non-empty chunks of {n_chunks} total"
    )


def __lldb_init_module(debugger, internal_dict):
    debugger.HandleCommand(
        "command script add -f dump_magazine.dump_magazine dump_magazine"
    )
    print("dump_magazine installed: dump_magazine <hex_addr> [output_dir] [marker]")
