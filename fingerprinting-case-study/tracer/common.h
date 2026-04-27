/*
 * common.h — Shared helpers (logging, timing, memory queries).
 */

#ifndef COMMON_H
#define COMMON_H

#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <sys/types.h>

#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/thread_policy.h>

#define PAGE_SZ 16384

static inline void log_emit(FILE* stream, const char* prefix, const char* fmt, ...) {
  if (prefix && prefix[0] != '\0') fputs(prefix, stream);
  va_list args;
  va_start(args, fmt);
  vfprintf(stream, fmt, args);
  va_end(args);
}

#define LOG_INFO(...)  log_emit(stderr, "[info] ",  __VA_ARGS__)
#define LOG_ERROR(...) log_emit(stderr, "[error] ", __VA_ARGS__)

static inline uint64_t now_ns(void) {
  static mach_timebase_info_data_t tb = {0};
  if (tb.denom == 0) mach_timebase_info(&tb);
  return mach_absolute_time() * tb.numer / tb.denom;
}

static inline void pin_perf_core(int tag) {
  pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
  thread_affinity_policy_data_t affinity = {tag};
  thread_policy_set(mach_thread_self(), THREAD_AFFINITY_POLICY,
                    (thread_policy_t)&affinity, 1);
}

static inline void pin_efficiency_core(int tag) {
  pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
  thread_affinity_policy_data_t affinity = {tag};
  thread_policy_set(mach_thread_self(), THREAD_AFFINITY_POLICY,
                    (thread_policy_t)&affinity, 1);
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
  if (sysctlbyname("vm.user_wire_limit", &v, &len, NULL, 0) != 0) return 0;
  return v;
}

static inline uint64_t get_current_wired_bytes(void) {
  vm_statistics64_data_t vm_stat = {0};
  mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
  if (host_statistics64(mach_host_self(), HOST_VM_INFO64,
                        (host_info64_t)&vm_stat, &count) != KERN_SUCCESS) {
    return 0;
  }
  return (uint64_t)vm_stat.wire_count * PAGE_SZ;
}

#endif /* COMMON_H */
