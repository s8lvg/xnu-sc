# WKdm Compression Side-Channel PoC

This is the PoC for the compression side-channel. It requires that you run on the same user as the victim bevause we use a proc-based interface that tells us when a page gets compressed. There is a slower variant monitoring decompression that does not require this in `decompression-side-channel/`. 

## Build
```sh
make
```
Produces `build/victim` and `build/attacker`.

## Quick run
Terminal 1:
```sh
./build/victim 0x12345678
```

Terminal 2 (same user, no root):
```sh
./build/attacker <victim_pid> 0x48D15 0x48D15
```

Expected key output:
```text
Stage 1 complete: upper=0x12345400 bit9=1
Recovered: 0x12345678
```

## In case it does not work
- Increase `ATTACK_CLASSIFY_MARGIN` in `include/attack.h` to reduce false positives (slower).
