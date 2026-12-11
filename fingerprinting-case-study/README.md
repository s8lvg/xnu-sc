# Fingerprinting Case Study

## Local pywb Replay

The live/Wayback collection phase should be separate from compressor tracing.
Fetch each website once into WARC/WACZ, import it into pywb, then run repeated
fingerprint traces against `127.0.0.1`. This avoids repeated Internet Archive
replay requests and makes the trace input reproducible.

The study dataset currently has 30 website labels in `data/results_30x100`.
The matching target list is:

```sh
sites_30_study.txt
```

To pin those sites to an Internet Archive replay timestamp:

```sh
python3 scripts/make_wayback_targets.py \
  sites_30_study.txt \
  --timestamp 20250430120000 \
  --out sites_30_wayback_20250430.txt
```

To capture those replay pages into WARCs from a host with GNU wget:

```sh
WARC_WAIT_S=120 \
WARC_RANDOM_WAIT=1 \
scripts/crawl_warc_wget.sh \
  sites_30_wayback_20250430.txt \
  data/warc/wayback30_20250430
```

`crawl_warc_wget.sh` uses `--page-requisites` by default, so one target can
still fetch many replay resources. Keep `WARC_WAIT_S` conservative when the
source is `web.archive.org`.

To create/update a pywb collection from captured WARCs:

```sh
scripts/pywb_collection.sh \
  wayback30_20250430 \
  data/warc/wayback30_20250430
```

On lab hosts where `python3 -m venv` is broken, pass a Python that already has
pip, for example:

```sh
PYTHON=.venv/bin/python scripts/pywb_collection.sh \
  wayback30_20250430 \
  data/warc/wayback30_20250430
```

Generate target URLs for local replay:

```sh
python3 scripts/make_pywb_replay_targets.py \
  sites_30_wayback_20250430.txt \
  --collection wayback30_20250430 \
  --out sites_30_pywb_wayback_20250430.txt
```

Serve pywb locally:

```sh
PYWB_PORT=8080 scripts/pywb_serve.sh
```

Then trace against the local replay targets:

```sh
.venv/bin/python fingerprint-websites.py \
  -f sites_30_pywb_wayback_20250430.txt \
  -n 100 \
  -o data/results_pywb_wayback30_100x \
  --buffer-samples 1000000
```

Finally convert and classify:

```sh
.venv/bin/python convert.py \
  data/results_pywb_wayback30_100x \
  --out data/prepared_pywb_wayback30_100x

.venv/bin/python classify.py data/prepared_pywb_wayback30_100x
```

Notes:

- `wb-manager add --unpack-wacz` can import WACZ files if we switch from wget
  WARCs to a browser-based recorder later.
- The pywb server can run from a separate venv under `data/pywb/.venv`; this is
  preferable because pywb and Playwright currently want different `greenlet`
  versions.
- Replay URLs have the form
  `http://127.0.0.1:8080/<collection>/id_/<captured-url>` by default.
  The `id_` replay modifier returns the raw captured response without pywb's
  frame UI.
