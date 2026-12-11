#ifndef PRESSURE_H
#define PRESSURE_H

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysctl.h>

#include <mach/mach.h>
#include <mach/mach_host.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <time.h>
#include <unistd.h>

#include "common.h"

#define ONE_GB ((size_t)1024 * 1024 * 1024)
#define CHURN_RAM_PCT 80

typedef struct {
  uint8_t* base;
  uint8_t* end;
  uint8_t* head;
  uint8_t* tail;
  volatile int*  stop_flag;
  volatile int*  pause_flag;   /* set to 1 to pause; worker spins while set */
  _Atomic int    is_paused;    /* worker sets 1 while paused, 0 when running */
  int core_tag;
  const uint8_t* fill_buf;    /* static pattern written on each page touch */
} churn_worker_t;

typedef struct {
  uint8_t* wired;
  size_t wire_bytes;

  uint8_t* churn_map;
  size_t churn_map_sz;

  uint8_t* cold_map;       /* cold allocation incl. guard pages */
  size_t cold_bytes;

  churn_worker_t* workers;
  pthread_t* threads;
  int n_workers;
  volatile int stop_bg;
  volatile int pause_bg;   /* set to 1 to pause all workers; spin-based, no sleep */

  /* Static fill pattern used for all churn pages (not single-value so WKdm
   * compresses each copy independently to the same known size). */
  uint8_t churn_fill[PAGE_SZ];

  /* Compressed size of one churn page (rounded to 64-byte alignment).
   * Set by setup_pressure after measuring the fill pattern. */
  uint64_t churn_S;
} pressure_t;

#ifndef MLOCK_MAX_ATTEMPTS
#define MLOCK_MAX_ATTEMPTS 10
#endif

#define COLD_ALLOC_WAIT_MS 10000
#define COLD_ALLOC_MAX_RESIDENT_PCT 1

/* Incompressible cold pages shrink active+inactive past the wire limit. Guard pages isolate the region. */
static inline int setup_cold_alloc(pressure_t* p, int cold_mb) {
  if (cold_mb <= 0) {
    return 0;
  }
  size_t bytes = (size_t)cold_mb * 1024 * 1024;
  uint8_t* map = (uint8_t*)mmap(NULL, bytes + 2 * PAGE_SZ, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (map == MAP_FAILED) {
    LOG_ERROR("cold alloc: mmap failed: %s\n", strerror(errno));
    return -1;
  }
  if (mprotect(map + PAGE_SZ, bytes, PROT_READ | PROT_WRITE) != 0) {
    LOG_ERROR("cold alloc: mprotect failed: %s\n", strerror(errno));
    munmap(map, bytes + 2 * PAGE_SZ);
    return -1;
  }
  arc4random_buf(map + PAGE_SZ, bytes);
  p->cold_map = map;
  p->cold_bytes = bytes;
  return 0;
}

/* Block until churn has pushed the cold allocation into the compressor. */
static inline void wait_cold_alloc_compressed(const pressure_t* p) {
  if (!p->cold_map) {
    return;
  }
  uint64_t total = p->cold_bytes / PAGE_SZ;
  uint64_t resident = total;
  uint64_t t0 = now_ns();
  while (now_ns() - t0 < (uint64_t)COLD_ALLOC_WAIT_MS * 1000000ULL) {
    struct proc_regioninfo ri;
    if (proc_pidinfo(getpid(), PROC_PIDREGIONINFO, (uint64_t)(uintptr_t)(p->cold_map + PAGE_SZ), &ri,
                     sizeof(ri)) <= 0) {
      break;
    }
    resident = ri.pri_pages_resident;
    if (resident * 100 <= total * COLD_ALLOC_MAX_RESIDENT_PCT) {
      break;
    }
    struct timespec s = {0, 10000000L};
    nanosleep(&s, NULL);
  }
  double ms = (double)(now_ns() - t0) / 1e6;
  if (resident * 100 > total * COLD_ALLOC_MAX_RESIDENT_PCT) {
    LOG_WARN("cold alloc: %llu/%llu pages still resident after %.0f ms\n", (unsigned long long)resident,
             (unsigned long long)total, ms);
  } else {
    LOG_INFO("cold alloc: %zu MB compressed, %llu/%llu pages resident after %.0f ms\n", p->cold_bytes >> 20,
             (unsigned long long)resident, (unsigned long long)total, ms);
  }
}

/*
 * Churn worker thread: continuously cycles pages (memcpy head + madvise
 * DONTNEED tail).  Spins in place when pause_flag is set - no sleeps.
 */
static void* churn_worker_main(void* arg) {
  churn_worker_t* w = (churn_worker_t*)arg;
  pin_perf_core(w->core_tag);
  while (!*(w->stop_flag)) {
    /* Spin while paused, signalling is_paused so main thread can tell. */
    if (*(w->pause_flag)) {
      atomic_store_explicit(&w->is_paused, 1, memory_order_release);
      while (*(w->pause_flag) && !*(w->stop_flag)) {}
      atomic_store_explicit(&w->is_paused, 0, memory_order_release);
      continue;
    }

    /* Copy the full unique-upper22 pattern so every churn page has the same
     * known compressed size, enabling residue-based decompression sampling. */
    memcpy(w->head, w->fill_buf, PAGE_SZ);
    w->head += PAGE_SZ;
    if (w->head >= w->end) w->head = w->base;

    madvise(w->tail, PAGE_SZ, MADV_DONTNEED);
    w->tail += PAGE_SZ;
    if (w->tail >= w->end) w->tail = w->base;
  }
  return NULL;
}

/*
 * Pause all workers and spin until they are all paused.  No sleeps.
 * After this returns, no new pages are being cycled.
 */
static void pause_workers(pressure_t* p) {
  p->pause_bg = 1;
  for (int i = 0; i < p->n_workers; i++) {
    while (!atomic_load_explicit(&p->workers[i].is_paused, memory_order_acquire)) {}
  }
}

/*
 * Resume all workers.
 */
static void resume_workers(pressure_t* p) {
  p->pause_bg = 0;
}

/*
 * Wire as much physical RAM as possible via mlock, leaving `margin` bytes
 * of headroom below the kernel's user wire limit. Retries on transient
 * failures (EAGAIN/ENOMEM) up to MLOCK_MAX_ATTEMPTS times.
 */
static inline int setup_wired_region(pressure_t* p, uint64_t phys, size_t margin) {
  for (int attempt = 1; attempt <= MLOCK_MAX_ATTEMPTS; attempt++) {
    uint64_t wire_limit = get_user_wire_limit_bytes();
    uint64_t current_wired = get_current_wired_bytes();

    if (wire_limit <= current_wired + margin) {
      LOG_WARN("mlock try %d: no headroom (limit=%.2fGB, wired=%.2fGB, margin=%.2fGB)\n", attempt,
               (double)wire_limit / ONE_GB, (double)current_wired / ONE_GB, (double)margin / ONE_GB);
      continue;
    }
    uint64_t available = wire_limit - current_wired - margin;
    size_t try_wire = (size_t)(available / PAGE_SZ) * PAGE_SZ;
    if (try_wire == 0) {
      LOG_WARN("mlock try %d: available region too small\n", attempt);
      continue;
    }

    LOG_INFO("mlock try %d: limit %.2fGB, wired-now %.2fGB, target %.2fGB (%.1f%% of phys)\n", attempt,
                 (double)wire_limit / ONE_GB, (double)current_wired / ONE_GB, (double)try_wire / ONE_GB,
                 100.0 * ((double)try_wire / (double)phys));

    p->wired = (uint8_t*)mmap(NULL, try_wire, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (p->wired == MAP_FAILED) {
      int err = errno;
      p->wired = NULL;
      LOG_INFO("mlock retry %d: mmap failed: %s\n", attempt, strerror(err));
      continue;
    }

    for (size_t off = 0; off < try_wire; off += PAGE_SZ) {
      p->wired[off] = 0x42;
    }

    if (mlock(p->wired, try_wire) == 0) {
      p->wire_bytes = try_wire;
      return 0;
    }

    int err = errno;
    munmap(p->wired, try_wire);
    p->wired = NULL;

    if (err != EAGAIN && err != ENOMEM) {
      LOG_ERROR("mlock failed: %s\n", strerror(err));
      return -1;
    }
    LOG_INFO("mlock retry %d: mlock failed: %s\n", attempt, strerror(err));
  }

  LOG_ERROR("mlock failed after retries\n");
  return -1;
}

/* Set up decompression-oracle memory pressure: mlock most of RAM, then
 * cycle fixed-pattern pages through per-worker churn rings. */
static inline int setup_pressure(pressure_t* p, uint64_t phys, int margin_mb, int window_pct,
                                 int workers, int core_tag_base, int cold_alloc_mb) {
  memset(p, 0, sizeof(*p));

  /* Distinct upper-22-bit values force WKdm misses. All churn pages carry
   * identical content and therefore have the same compressed size. */
  uint32_t* words = (uint32_t*)p->churn_fill;
  for (int i = 0; i < 256; i++) {
    words[i] = 0x80000000u | ((uint32_t)(i + 1) << 10);
  }

  size_t margin = (size_t)margin_mb * 1024 * 1024;
  if (setup_wired_region(p, phys, margin) < 0) {
    return -1;
  }
  if (setup_cold_alloc(p, cold_alloc_mb) < 0) {
    return -1;
  }

  /* Churn region: CHURN_RAM_PCT% of remaining RAM. */
  size_t churn_pages_total = (((phys - p->wire_bytes) / PAGE_SZ) * CHURN_RAM_PCT) / 100;
  size_t pages_per_worker = churn_pages_total / (size_t)workers;
  size_t window_pages = (pages_per_worker * (size_t)window_pct) / 100;

  size_t churn_pages_used = pages_per_worker * (size_t)workers;
  p->churn_map_sz = churn_pages_used * PAGE_SZ;
  p->churn_map = (uint8_t*)mmap(NULL, p->churn_map_sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (p->churn_map == MAP_FAILED) {
    p->churn_map = NULL;
    return -1;
  }

  p->workers = (churn_worker_t*)calloc((size_t)workers, sizeof(churn_worker_t));
  if (!p->workers) {
    return -1;
  }

  p->n_workers = workers;
  p->stop_bg = 0;
  p->pause_bg = 0;

  for (int i = 0; i < workers; i++) {
    churn_worker_t* w = &p->workers[i];
    w->base = p->churn_map + (size_t)i * pages_per_worker * PAGE_SZ;
    w->end = w->base + pages_per_worker * PAGE_SZ;
    w->tail = w->base;
    w->head = w->base + window_pages * PAGE_SZ;
    if (w->head >= w->end) {
      w->head = w->base;
    }
    w->stop_flag  = &p->stop_bg;
    w->pause_flag = &p->pause_bg;
    atomic_store_explicit(&w->is_paused, 0, memory_order_relaxed);
    w->core_tag   = core_tag_base + i;
    w->fill_buf   = p->churn_fill;
    for (size_t j = 0; j < window_pages; j++) {
      memcpy(w->base + j * PAGE_SZ, p->churn_fill, PAGE_SZ);
    }
  }

  p->threads = (pthread_t*)calloc((size_t)p->n_workers, sizeof(pthread_t));
  if (!p->threads) {
    return -1;
  }
  for (int i = 0; i < p->n_workers; i++) {
    if (pthread_create(&p->threads[i], NULL, churn_worker_main, &p->workers[i]) != 0) {
      return -1;
    }
  }
  wait_cold_alloc_compressed(p);

  /* Measure compressed size of one churn page; store in pressure_t for oracle use. */
  {
    uint32_t comp_buf[WORDS_PER_PAGE * 2];
    size_t raw_s = wkdm_compress((uint32_t*)p->churn_fill, comp_buf, WORDS_PER_PAGE, NULL);
    p->churn_S = (raw_s + 63u) & ~(uint64_t)63u;
    LOG_INFO("churn: workers=%d pages/worker=%zu churn_S=%llu core-tags=%d..%d\n",
             workers, pages_per_worker, (unsigned long long)p->churn_S,
             core_tag_base, core_tag_base + workers - 1);
    if (p->churn_S <= 192) {
      LOG_ERROR("churn compressed size %llu is too small for decompression classification\n",
                (unsigned long long)p->churn_S);
      return -1;
    }
  }
  return 0;
}

static inline void teardown_pressure(pressure_t* p) {
  if (!p) {
    return;
  }

  p->stop_bg = 1;
  for (int i = 0; i < p->n_workers; i++) {
    pthread_join(p->threads[i], NULL);
  }
  free(p->threads);
  p->threads = NULL;

  free(p->workers);
  p->workers = NULL;
  p->n_workers = 0;

  if (p->wired) {
    munlock(p->wired, p->wire_bytes);
    munmap(p->wired, p->wire_bytes);
    p->wired = NULL;
    p->wire_bytes = 0;
  }
  if (p->churn_map) {
    munmap(p->churn_map, p->churn_map_sz);
    p->churn_map = NULL;
    p->churn_map_sz = 0;
  }
  if (p->cold_map) {
    munmap(p->cold_map, p->cold_bytes + 2 * PAGE_SZ);
    p->cold_map = NULL;
    p->cold_bytes = 0;
  }
}

#endif /* PRESSURE_H */
