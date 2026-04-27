/*
 * svp_pressure.h — Memory pressure with SVP-clean churn pages.
 *
 * Same as pressure.h but churn workers write two distinct non-zero
 * words per page so that churn pages are NOT SVP-compressible
 * (neither zero-page nor single-value-page). This eliminates
 * background SVP counter noise during measurement.
 */

#ifndef SVP_PRESSURE_H
#define SVP_PRESSURE_H

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysctl.h>

#include <mach/mach.h>
#include <mach/mach_host.h>

#include "common.h"

#define ONE_GB ((size_t)1024 * 1024 * 1024)
#define CHURN_RAM_PCT 80

typedef struct {
  uint8_t* base;
  uint8_t* end;
  uint8_t* head;
  uint8_t* tail;
  volatile int* stop_flag;
  int core_tag;
} churn_worker_t;

typedef struct {
  uint8_t* wired;
  size_t wire_bytes;

  uint8_t* churn_map;
  size_t churn_map_sz;

  churn_worker_t* workers;
  pthread_t* threads;
  int n_workers;
  volatile int stop_bg;
} pressure_t;

#ifndef MLOCK_MAX_ATTEMPTS
#define MLOCK_MAX_ATTEMPTS 10
#endif

/*
 * Write two distinct non-zero values to the page so it is not
 * SVP-compressible (not all-zero, not single-value).
 */
static inline void churn_dirty_page(uint8_t* page) {
  ((uint32_t*)page)[0] = 0xDEADBEEFu;
  ((uint32_t*)page)[1] = 0xCAFEBABEu;
}

static void* churn_worker_main(void* arg) {
  churn_worker_t* w = (churn_worker_t*)arg;
  pin_perf_core(w->core_tag);
  while (!*(w->stop_flag)) {
    churn_dirty_page(w->head);
    w->head += PAGE_SZ;
    if (w->head >= w->end) {
      w->head = w->base;
    }

    madvise(w->tail, PAGE_SZ, MADV_DONTNEED);
    w->tail += PAGE_SZ;
    if (w->tail >= w->end) {
      w->tail = w->base;
    }
  }
  return NULL;
}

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

static __attribute__((unused)) int setup_pressure(pressure_t* p, uint64_t phys, int margin_mb, int window_pct,
                                                  int workers, int core_tag_base) {
  memset(p, 0, sizeof(*p));

  size_t margin = (size_t)margin_mb * 1024 * 1024;
  if (setup_wired_region(p, phys, margin) < 0) {
    return -1;
  }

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

  for (int i = 0; i < workers; i++) {
    churn_worker_t* w = &p->workers[i];
    w->base = p->churn_map + (size_t)i * pages_per_worker * PAGE_SZ;
    w->end = w->base + pages_per_worker * PAGE_SZ;
    w->tail = w->base;
    w->head = w->base + window_pages * PAGE_SZ;
    if (w->head >= w->end) {
      w->head = w->base;
    }
    w->stop_flag = &p->stop_bg;
    w->core_tag = core_tag_base + i;
    /* Dirty initial window pages to avoid SVP zero compression. */
    for (size_t j = 0; j < window_pages; j++) {
      churn_dirty_page(w->base + j * PAGE_SZ);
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

  LOG_INFO("churn: workers=%d pages/worker=%zu core-tags=%d..%d\n", workers, pages_per_worker, core_tag_base,
               core_tag_base + workers - 1);
  return 0;
}

static __attribute__((unused)) void teardown_pressure(pressure_t* p) {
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
}

#endif /* SVP_PRESSURE_H */
