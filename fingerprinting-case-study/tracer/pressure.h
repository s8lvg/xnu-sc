#ifndef PRESSURE_H
#define PRESSURE_H

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "common.h"

#define ONE_GB ((size_t)1024 * 1024 * 1024)
#define CHURN_RAM_PCT 80
#define MLOCK_MAX_ATTEMPTS 20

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

/*
 * Churn worker thread: continuously cycles pages (single-word touch on
 * head + madvise DONTNEED on tail).  Compression oracle doesn't need a
 * specific fill pattern - churn pages compress to zero-page tokens.
 */
static void* churn_worker_main(void* arg) {
  churn_worker_t* w = (churn_worker_t*)arg;
  pin_efficiency_core(w->core_tag);
  while (!*(w->stop_flag)) {
    *(uint32_t*)w->head = 0u;
    w->head += PAGE_SZ;
    if (w->head >= w->end) w->head = w->base;

    madvise(w->tail, PAGE_SZ, MADV_DONTNEED);
    w->tail += PAGE_SZ;
    if (w->tail >= w->end) w->tail = w->base;
  }
  return NULL;
}

/*
 * Wire as much physical RAM as possible: compute target from the (static)
 * wire limit minus currently-wired pages minus a small margin, then mmap,
 * write a byte to each page (break zero-page sharing - otherwise mlocked
 * anon pages may back-share a single zero frame and produce no real
 * pressure), then mlock.  Retry on EAGAIN (transient race with another
 * wirer).
 */
static inline int setup_wired_region(pressure_t* p, uint64_t phys, size_t margin) {
  uint64_t wire_limit = get_user_wire_limit_bytes();
  uint64_t current_wired = get_current_wired_bytes();

  if (wire_limit <= current_wired + margin) {
    LOG_ERROR("mlock: no headroom (limit=%.2fGB wired=%.2fGB margin=%.2fGB)\n",
              (double)wire_limit / ONE_GB, (double)current_wired / ONE_GB, (double)margin / ONE_GB);
    return -1;
  }

  size_t target = ((wire_limit - current_wired - margin) / PAGE_SZ) * PAGE_SZ;

  p->wired = (uint8_t*)mmap(NULL, target, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (p->wired == MAP_FAILED) {
    p->wired = NULL;
    LOG_ERROR("mmap(%.2fGB) failed: %s\n", (double)target / ONE_GB, strerror(errno));
    return -1;
  }

  for (size_t off = 0; off < target; off += PAGE_SZ) {
    p->wired[off] = 0x42;
  }

  for (int attempt = 1; attempt <= MLOCK_MAX_ATTEMPTS; attempt++) {
    if (mlock(p->wired, target) == 0) {
      p->wire_bytes = target;
      LOG_INFO("mlock: wired %.2fGB (%.1f%% of phys) on attempt %d\n",
               (double)target / ONE_GB, 100.0 * (double)target / (double)phys, attempt);
      return 0;
    }
    if (errno != EAGAIN) {
      LOG_ERROR("mlock failed: %s\n", strerror(errno));
      break;
    }
  }

  munmap(p->wired, target);
  p->wired = NULL;
  LOG_ERROR("mlock failed after %d attempts\n", MLOCK_MAX_ATTEMPTS);
  return -1;
}

/*
 * Set up memory pressure: mlock most of RAM, then split the remaining
 * physical memory into per-worker churn ring buffers. Each worker keeps
 * window_pct% of its region resident while cycling the rest via
 * MADV_DONTNEED.  Workers write a single zero word per head page - the
 * resulting churn pages compress to zero-page tokens, so co-compressed
 * churn contributes multiples of 64 bytes and the attacker's exact-delta
 * (128/192) classification is noise-free.
 */
static inline int setup_pressure(pressure_t* p, uint64_t phys, int margin_mb, int window_pct,
                                 int workers, int core_tag_base) {
  memset(p, 0, sizeof(*p));

  size_t margin = (size_t)margin_mb * 1024 * 1024;
  if (setup_wired_region(p, phys, margin) < 0) {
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
    w->stop_flag = &p->stop_bg;
    w->core_tag  = core_tag_base + i;
  }

  LOG_INFO("churn: workers=%d pages/worker=%zu core-tags=%d..%d\n",
           workers, pages_per_worker, core_tag_base, core_tag_base + workers - 1);

  for (int i = 0; i < workers; i++) {
    if (pthread_create(&p->threads[i], NULL, churn_worker_main, &p->workers[i]) != 0) {
      return -1;
    }
  }
  return 0;
}

static inline void teardown_pressure(pressure_t* p) {
  if (!p) return;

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

#endif /* PRESSURE_H */
