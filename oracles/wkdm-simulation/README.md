# WKdm Simulation

This directory contains the simulation subset copied from
`~/wkdm-side-channel`.

It is kept separate from the paper code so we can reuse the
reverse-engineered WKdm model for later paper measurements
without pulling over the full side-channel project.

Included here:

- `src/sim.c`
- `src/common.h`
- `lib/wkdm/wkdm.c`
- `lib/wkdm/wkdm.h`

Build with:

```sh
make
```

Useful sweep forms:

```sh
./build/sim sweep --trials 50 --max-nv 32
./build/sim sweep --layout random-gap --gap-words 8 --min-nv 16 --max-nv 16 --trials 50
./build/sim sweep --layout random-gap --prefix-gap-words 16 --gap-words 0 --min-nv 1 --max-nv 1 --trials 200
```
