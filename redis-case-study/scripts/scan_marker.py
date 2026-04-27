# lldb script: find a 4MB writable anonymous magazine that contains a marker.
# Usage:
#   lldb -p <PID> -b -o "command script import scripts/scan_marker.py" \
#                    -o "scan_marker WKDM_MK_..."
# Reports any 4MB-aligned writable anonymous region whose contents contain
# the marker, with match count. The probe magazine is the one with EXACTLY
# 2 matches (probe SDS + victim SDS, both at slot offsets in the same
# 16KB chunk). Other matches in different bins are command-buffer decoys.

import lldb


def _scan(process, marker_bytes):
    region_list = process.GetMemoryRegions()
    n = region_list.GetSize()
    found = []
    for i in range(n):
        region = lldb.SBMemoryRegionInfo()
        region_list.GetMemoryRegionAtIndex(i, region)
        if not region.IsWritable():
            continue
        # Skip mapped files / named regions; bin magazines are anon.
        name = region.GetName() if hasattr(region, "GetName") else None
        if name:
            continue
        start = region.GetRegionBase()
        end = region.GetRegionEnd()
        size = end - start
        if size != 4 * 1024 * 1024 or (start % (4 * 1024 * 1024)) != 0:
            continue
        err = lldb.SBError()
        data = process.ReadMemory(start, size, err)
        if err.Fail() or not data:
            continue
        count = 0
        offsets = []
        idx = 0
        while True:
            j = data.find(marker_bytes, idx)
            if j < 0:
                break
            count += 1
            offsets.append(j)
            idx = j + 1
        if count > 0:
            found.append((start, count, offsets))
    return found


def scan_marker(debugger, command, exe_ctx, result, internal_dict):
    parts = command.strip().split()
    if not parts:
        result.SetError("usage: scan_marker <marker_string>")
        return
    marker = parts[0].encode()
    process = exe_ctx.GetProcess()
    if not process or not process.IsValid():
        # Fallback: get process from debugger's selected target.
        target = debugger.GetSelectedTarget()
        if target:
            process = target.GetProcess()
    if not process or not process.IsValid():
        result.SetError("no valid process attached")
        return

    found = _scan(process, marker)

    if not found:
        result.AppendMessage("NO_MATCHES")
        return

    for (addr, count, offs) in found:
        # show first 4 offsets for diagnostic
        offs_str = ",".join(hex(o) for o in offs[:4])
        result.AppendMessage(f"MAGAZINE 0x{addr:x} matches={count} offsets=[{offs_str}]")

    # Disambiguation: target magazine has exactly 2 matches at same 16KB chunk.
    candidates = []
    for (addr, count, offs) in found:
        if count != 2:
            continue
        # both offsets must fall in the same 16KB chunk
        if (offs[0] // (16 * 1024)) == (offs[1] // (16 * 1024)):
            candidates.append((addr, count, offs))

    if len(candidates) == 1:
        addr = candidates[0][0]
        result.AppendMessage(f"PROBE_MAGAZINE 0x{addr:x}")
    elif len(candidates) > 1:
        # multiple — still pick the one with smallest chunk-offset gap (probe and victim
        # are 224 bytes apart in adjacent slots).
        best = min(candidates, key=lambda c: abs(c[2][1] - c[2][0]))
        addr = best[0]
        result.AppendMessage(f"PROBE_MAGAZINE 0x{addr:x} (picked best of {len(candidates)})")
    else:
        # Fallback: highest match count
        best = max(found, key=lambda c: c[1])
        result.AppendMessage(f"PROBE_MAGAZINE 0x{best[0]:x} (fallback, {best[1]} matches)")


def __lldb_init_module(debugger, internal_dict):
    debugger.HandleCommand(
        "command script add -f scan_marker.scan_marker scan_marker"
    )
    print("scan_marker installed: scan_marker <marker>")
