# WKdm Reverse Engineering Workspace
Some reveng experiments to work out how WKdm compression works on Macos.
Python scritps in `drivers/` drive the experiments, C code in `src/` implements a kernel module to run WKdm from userspace.

## Build

```sh
cd kernel-module
make
sudo insmod wkdmc_probe.ko
```

## Proc Interface

- write one 16KiB page to `/proc/wkdmc`
- read raw compressed bytes from `/proc/wkdmc`
- read the last `x0` status from `/proc/wkdmc_status` as little-endian `u64`

