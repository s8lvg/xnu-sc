/*
 * common.h - Shared helpers: logging, env parsing, timing, and sysctl reads.
 */

#ifndef COMMON_H
#define COMMON_H

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/sysctl.h>

#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/thread_policy.h>

#define PAGE_SZ 16384
#define WORDS_PER_PAGE (PAGE_SZ / 4)

static inline void log_emit(FILE* stream, const char* prefix, const char* fmt, ...) {
  if (prefix && prefix[0] != '\0') {
    fputs(prefix, stream);
  }

  va_list args;
  va_start(args, fmt);
  vfprintf(stream, fmt, args);
  va_end(args);
}

#define LOG_PHASE(...) log_emit(stderr, "[phase] ", __VA_ARGS__)
#define LOG_INFO(...) log_emit(stderr, "[info] ", __VA_ARGS__)
#define LOG_PROGRESS(...) log_emit(stderr, "[progress] ", __VA_ARGS__)
#define LOG_WARN(...) log_emit(stderr, "[warn] ", __VA_ARGS__)
#define LOG_ERROR(...) log_emit(stderr, "[error] ", __VA_ARGS__)
#define LOG_RESULT(...) log_emit(stdout, "", __VA_ARGS__)

#define ENV_INT(name, def)    (getenv(name) ? atoi(getenv(name)) : (def))
#define ENV_DOUBLE(name, def) (getenv(name) ? atof(getenv(name)) : (def))

/* victim word position (middle of 16KB page) */
#define VICTIM_POS 2048

/* Shared attack & pressure defaults */
#define ATTACK_MULTI_K 16
#define ATTACK_PRESSURE_MARGIN_MB 25
#define ATTACK_CHURN_WORKERS 2
#define ATTACK_ATTACKER_CORE_TAG 1
#define ATTACK_CHURN_CORE_TAG_BASE 2
#define ATTACK_CHURN_WINDOW_PCT 93
#define ATTACK_COLD_ALLOC_MB 768
#define ATTACK_STAGE1_PROBE_LOW_BITS 0x1u

/* Classifier return values */
#define CLASSIFY_UNKNOWN (-1)
#define CLASSIFY_NOMATCH 0
#define CLASSIFY_MATCH 1

/* Shared Stage 1 / Stage 2 / DP filler calibration constants */
#define STAGE1_BIT9_PASSES 2
#define STAGE1_PROGRESS_INTERVAL 100
#define STAGE2_EXACT_SUFFIX 0x42u
#define STAGE2_LOWER_CANDIDATE_COUNT 512u
#define STAGE2_PROGRESS_INTERVAL 128
#define CAL_MAX_TARGET 680
#define CAL_DENSE_MIN 100
#define CAL_N_RETRIES 20
#define CAL_MAX_FILLER 32

/* Fast path for vm.compressor_compressed_bytes polling (monotonically increasing). */
static int g_cb_mib[CTL_MAXNAME];
static size_t g_cb_mib_len;

/* Fast path for vm.compressor_bytes_used polling (bidirectional: decreases on decompress). */
static int g_bused_mib[CTL_MAXNAME];
static size_t g_bused_mib_len;

/* Timing */
static mach_timebase_info_data_t g_timebase;

__attribute__((constructor)) static void init(void) {
  mach_timebase_info(&g_timebase);
  g_cb_mib_len = CTL_MAXNAME;
  if (sysctlnametomib("vm.compressor_compressed_bytes", g_cb_mib, &g_cb_mib_len) != 0) {
    LOG_ERROR("FATAL: sysctlnametomib(vm.compressor_compressed_bytes) failed\n");
    abort();
  }
  g_bused_mib_len = CTL_MAXNAME;
  if (sysctlnametomib("vm.compressor_bytes_used", g_bused_mib, &g_bused_mib_len) != 0) {
    LOG_ERROR("FATAL: sysctlnametomib(vm.compressor_bytes_used) failed\n");
    abort();
  }
}

static inline uint64_t now_ns(void) {
  uint64_t t = mach_absolute_time();
  return t * g_timebase.numer / g_timebase.denom;
}

static inline void pin_perf_core(int tag) {
  pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);

  thread_affinity_policy_data_t affinity = {tag};
  thread_policy_set(mach_thread_self(), THREAD_AFFINITY_POLICY, (thread_policy_t)&affinity, 1);
}

static inline uint64_t get_phys_mem(void) {
  uint64_t v = 0;
  size_t len = sizeof(v);
  sysctlbyname("hw.memsize", &v, &len, NULL, 0);
  return v;
}

static inline uint64_t get_user_wire_limit_bytes(void) {
  uint64_t v = 0;
  size_t len = sizeof(v);
  if (sysctlbyname("vm.user_wire_limit", &v, &len, NULL, 0) != 0) {
    return 0;
  }
  return v;
}

static inline uint64_t get_current_wired_bytes(void) {
  vm_statistics64_data_t vm_stat = {0};
  mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
  if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vm_stat, &count) != KERN_SUCCESS) {
    return 0;
  }
  return (uint64_t)vm_stat.wire_count * PAGE_SZ;
}

/* VM compressor state */
static inline uint64_t get_compressed_bytes(void) {
  uint64_t v = 0;
  size_t len = sizeof(v);
  if (sysctl(g_cb_mib, (u_int)g_cb_mib_len, &v, &len, NULL, 0) != 0) {
    LOG_ERROR("FATAL: sysctl(vm.compressor_compressed_bytes) failed: %s\n", strerror(errno));
    abort();
  }
  return v;
}

/* Current bytes stored in compressor pool (decreases when pages are decompressed). */
static inline uint64_t get_compressor_bytes_used(void) {
  uint64_t v = 0;
  size_t len = sizeof(v);
  if (sysctl(g_bused_mib, (u_int)g_bused_mib_len, &v, &len, NULL, 0) != 0) {
    LOG_ERROR("FATAL: sysctl(vm.compressor_bytes_used) failed: %s\n", strerror(errno));
    abort();
  }
  return v;
}

#endif /* COMMON_H */
