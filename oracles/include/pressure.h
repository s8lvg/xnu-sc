#ifndef PRESSURE_H
#define PRESSURE_H

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <time.h>
#include <unistd.h>

#include "common.h"

#define ONE_GB ((size_t)1024 * 1024 * 1024)
#define CHURN_RAM_PCT 80
#define MLOCK_MAX_ATTEMPTS 20
#define COLD_ALLOC_WAIT_MS 10000
#define COLD_ALLOC_MAX_RESIDENT_PCT 1

/*
 * Churn page-fill pattern:
 *   CHURN_FILL_ZERO:      Write a single 0u word per page so churn pages
 *                         compress to zero-page tokens (compression oracle).
 *   CHURN_FILL_WKDM_MISS: Copy a 256-word WKdm MISS pattern per page so churn
 *                         pages allocate compressor segments (decompression oracle).
 *   CHURN_FILL_SVP_CLEAN: Write two distinct non-zero words per page so churn
 *                         pages are neither zero nor single-value (SVP oracle).
 */
typedef enum {
  CHURN_FILL_ZERO = 0,
  CHURN_FILL_WKDM_MISS,
  CHURN_FILL_SVP_CLEAN,
} churn_fill_mode_t;

typedef struct {
  uint8_t* base;
  uint8_t* end;
  uint8_t* head;
  uint8_t* tail;
  volatile int* stop_flag;
  volatile int* pause_flag;    /* set to 1 to pause; worker spins while set */
  _Atomic int is_paused;       /* worker sets 1 while paused, 0 when running */
  int core_tag;
  churn_fill_mode_t fill_mode;
  const uint8_t* fill_buf;     /* pattern used when fill_mode == CHURN_FILL_WKDM_MISS */
} churn_worker_t;

typedef struct {
  uint8_t* wired;
  size_t wire_bytes;

  uint8_t* churn_map;
  size_t churn_map_sz;

  uint8_t* cold_map;           /* cold allocation incl. guard pages */
  size_t cold_bytes;

  churn_worker_t* workers;
  pthread_t* threads;
  int n_workers;
  volatile int stop_bg;
  volatile int pause_bg;       /* set to 1 to pause all workers; spin-based */

  uint8_t churn_fill[PAGE_SZ]; /* pattern written in CHURN_FILL_WKDM_MISS mode */
} pressure_t;

static inline void churn_touch_page(uint8_t* page, churn_fill_mode_t mode, const uint8_t* fill_buf) {
  switch (mode) {
  case CHURN_FILL_ZERO:
    *(uint32_t*)page = 0u;
    break;
  case CHURN_FILL_WKDM_MISS:
    memcpy(page, fill_buf, PAGE_SZ);
    break;
  case CHURN_FILL_SVP_CLEAN:
    ((uint32_t*)page)[0] = 0xDEADBEEFu;
    ((uint32_t*)page)[1] = 0xCAFEBABEu;
    break;
  }
}

static void* churn_worker_main(void* arg) {
  churn_worker_t* w = (churn_worker_t*)arg;
  pin_perf_core(w->core_tag);
  while (!*(w->stop_flag)) {
    if (*(w->pause_flag)) {
      atomic_store_explicit(&w->is_paused, 1, memory_order_release);
      while (*(w->pause_flag) && !*(w->stop_flag)) {}
      atomic_store_explicit(&w->is_paused, 0, memory_order_release);
      continue;
    }

    churn_touch_page(w->head, w->fill_mode, w->fill_buf);
    w->head += PAGE_SZ;
    if (w->head >= w->end) w->head = w->base;

    madvise(w->tail, PAGE_SZ, MADV_DONTNEED);
    w->tail += PAGE_SZ;
    if (w->tail >= w->end) w->tail = w->base;
  }
  return NULL;
}

/* Pause all workers and spin until they are all paused. */
static inline void pause_workers(pressure_t* p) {
  p->pause_bg = 1;
  for (int i = 0; i < p->n_workers; i++) {
    while (!atomic_load_explicit(&p->workers[i].is_paused, memory_order_acquire)) {}
  }
}

/* Resume all workers. */
static inline void resume_workers(pressure_t* p) {
  p->pause_bg = 0;
}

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
      LOG_INFO("mlock: wired %.2fGB (%.1f%% of phys) on attempt %d\n",
               (double)try_wire / ONE_GB, 100.0 * (double)try_wire / (double)phys, attempt);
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

  LOG_ERROR("mlock failed after %d attempts\n", MLOCK_MAX_ATTEMPTS);
  return -1;
}

/*
 * Set up memory pressure: mlock most of RAM, then split the remaining
 * physical memory into per-worker churn ring buffers. Each worker keeps
 * window_pct% of its region resident while cycling the rest via MADV_DONTNEED.
 */
static inline int setup_pressure_mode(pressure_t* p, uint64_t phys, int margin_mb, int window_pct,
                                      int workers, int core_tag_base, int cold_alloc_mb,
                                      churn_fill_mode_t fill_mode) {
  memset(p, 0, sizeof(*p));

  if (fill_mode == CHURN_FILL_WKDM_MISS) {
    /* 256 words with distinct upper-22 bits (WKdm MISSes), rest zero. */
    uint32_t* words = (uint32_t*)p->churn_fill;
    for (int i = 0; i < 256; i++) {
      words[i] = 0x80000000u | ((uint32_t)(i + 1) << 10);
    }
  }

  size_t margin = (size_t)margin_mb * 1024 * 1024;
  if (setup_wired_region(p, phys, margin) < 0) {
    return -1;
  }
  if (setup_cold_alloc(p, cold_alloc_mb) < 0) {
    return -1;
  }

  size_t churn_pages_total = (((phys - p->wire_bytes) / PAGE_SZ) * CHURN_RAM_PCT) / 100;
  size_t pages_per_worker = churn_pages_total / (size_t)workers;
  size_t window_pages = (pages_per_worker * (size_t)window_pct) / 100;

  p->churn_map_sz = pages_per_worker * (size_t)workers * PAGE_SZ;
  p->churn_map = (uint8_t*)mmap(NULL, p->churn_map_sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (p->churn_map == MAP_FAILED) {
    p->churn_map = NULL;
    return -1;
  }

  p->workers = (churn_worker_t*)calloc((size_t)workers, sizeof(churn_worker_t));
  if (!p->workers) return -1;
  p->threads = (pthread_t*)calloc((size_t)workers, sizeof(pthread_t));
  if (!p->threads) return -1;
  p->n_workers = workers;

  for (int i = 0; i < workers; i++) {
    churn_worker_t* w = &p->workers[i];
    w->base = p->churn_map + (size_t)i * pages_per_worker * PAGE_SZ;
    w->end  = w->base + pages_per_worker * PAGE_SZ;
    w->tail = w->base;
    w->head = w->base + window_pages * PAGE_SZ;
    if (w->head >= w->end) w->head = w->base;
    w->stop_flag  = &p->stop_bg;
    w->pause_flag = &p->pause_bg;
    atomic_store_explicit(&w->is_paused, 0, memory_order_relaxed);
    w->core_tag   = core_tag_base + i;
    w->fill_mode  = fill_mode;
    w->fill_buf   = p->churn_fill;

    if (fill_mode != CHURN_FILL_ZERO) {
      for (size_t j = 0; j < window_pages; j++) {
        churn_touch_page(w->base + j * PAGE_SZ, fill_mode, p->churn_fill);
      }
    }
  }

  LOG_INFO("churn: workers=%d pages/worker=%zu core-tags=%d..%d\n",
           workers, pages_per_worker, core_tag_base, core_tag_base + workers - 1);

  for (int i = 0; i < workers; i++) {
    if (pthread_create(&p->threads[i], NULL, churn_worker_main, &p->workers[i]) != 0) {
      return -1;
    }
  }
  wait_cold_alloc_compressed(p);
  return 0;
}

static inline int setup_pressure_compression(pressure_t* p, uint64_t phys, int margin_mb, int window_pct,
                                             int workers, int core_tag_base, int cold_alloc_mb) {
  return setup_pressure_mode(p, phys, margin_mb, window_pct, workers, core_tag_base,
                             cold_alloc_mb, CHURN_FILL_ZERO);
}

static inline int setup_pressure_decompression(pressure_t* p, uint64_t phys, int margin_mb, int window_pct,
                                               int workers, int core_tag_base, int cold_alloc_mb) {
  return setup_pressure_mode(p, phys, margin_mb, window_pct, workers, core_tag_base,
                             cold_alloc_mb, CHURN_FILL_WKDM_MISS);
}

static inline int setup_pressure_svp(pressure_t* p, uint64_t phys, int margin_mb, int window_pct,
                                     int workers, int core_tag_base) {
  return setup_pressure_mode(p, phys, margin_mb, window_pct, workers, core_tag_base,
                             0, CHURN_FILL_SVP_CLEAN);
}

static inline void teardown_pressure(pressure_t* p) {
  if (!p) return;

  p->stop_bg = 1;
  p->pause_bg = 0;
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
