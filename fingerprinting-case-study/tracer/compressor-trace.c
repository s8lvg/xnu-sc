/*
 * compressor-trace - long-lived tracer with FIFO command interface.
 *
 * Layout under <runtime_dir>:
 *   cmd          (FIFO, orchestrator -> tracer)
 *   status       (FIFO, tracer -> orchestrator)
 *   out/         (output dir)
 *     t_ns.bin
 *     <sysctl>.bin   (one per configured sysctl)
 *
 * Commands (one per line on cmd):
 *   configure <sysctl_list_path> <buffer_samples> <interval_us>
 *   start
 *   stop
 *   quit
 *
 * Replies (one line on status):
 *   ok counters=N | ok | samples=N | err: ...
 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "common.h"
#include "pressure.h"

#define MAX_SYSCTLS         64
#define MARGIN_MB_DEFAULT   128
#define CHURN_WINDOW_PCT    20
#define CHURN_WORKERS       2
#define ATTACKER_CORE_TAG   1
#define CHURN_CORE_TAG_BASE 2
#define PRESSURE_SETTLE_US  25000

typedef struct {
  char     name[256];
  char     filename[260];      /* name + ".bin" */
  int      mib[CTL_MAXNAME];
  size_t   mib_len;
  uint64_t *buf;               /* [g_buffer_samples] */
} sysctl_t;

static sysctl_t  g_sysctls[MAX_SYSCTLS];
static size_t    g_n_sysctls = 0;
static uint64_t *g_t_ns = NULL;
static size_t    g_buffer_samples = 0;

static size_t   g_write_idx = 0;
static bool     g_running = false;
static uint64_t g_start_ns = 0;
static pressure_t g_pressure = {0};

static char g_out_dir[PATH_MAX];
static char g_cmd_path[PATH_MAX];
static char g_status_path[PATH_MAX];
static FILE *g_status = NULL;
static FILE *g_cmd = NULL;

static void status_emit(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(g_status, fmt, ap);
  va_end(ap);
  fputc('\n', g_status);
  fflush(g_status);
}

static void free_config(void) {
  free(g_t_ns);
  g_t_ns = NULL;
  for (size_t i = 0; i < g_n_sysctls; i++) {
    free(g_sysctls[i].buf);
    g_sysctls[i].buf = NULL;
  }
  g_n_sysctls = 0;
  g_buffer_samples = 0;
}

static void do_configure(const char *list_path, size_t buffer_samples) {
  if (g_running) { status_emit("err: stop first"); return; }
  free_config();

  FILE *f = fopen(list_path, "r");
  if (!f) { status_emit("err: open %s: %s", list_path, strerror(errno)); return; }

  char line[512];
  while (fgets(line, sizeof(line), f) && g_n_sysctls < MAX_SYSCTLS) {
    char *p = line;
    while (*p && isspace((unsigned char)*p)) p++;
    char *e = p + strlen(p);
    while (e > p && isspace((unsigned char)e[-1])) e--;
    *e = '\0';
    if (!*p || *p == '#') continue;

    sysctl_t *s = &g_sysctls[g_n_sysctls];
    snprintf(s->name, sizeof(s->name), "%s", p);
    snprintf(s->filename, sizeof(s->filename), "%s.bin", p);

    s->mib_len = CTL_MAXNAME;
    sysctlnametomib(s->name, s->mib, &s->mib_len);
    s->buf = calloc(buffer_samples, sizeof(uint64_t));
    g_n_sysctls++;
  }
  fclose(f);

  g_t_ns = calloc(buffer_samples, sizeof(uint64_t));
  g_buffer_samples = buffer_samples;

  status_emit("ok counters=%zu", g_n_sysctls);
}

static void capture_sample(void) {
  size_t i = g_write_idx;
  g_t_ns[i] = now_ns() - g_start_ns;
  for (size_t k = 0; k < g_n_sysctls; k++) {
    sysctl_t *s = &g_sysctls[k];
    uint64_t v = 0;
    size_t len = sizeof(v);
    sysctl(s->mib, (u_int)s->mib_len, &v, &len, NULL, 0);
    s->buf[i] = v;
  }
  g_write_idx = i + 1;
  if (g_write_idx >= g_buffer_samples) g_running = false;
}

static void do_start(void) {
  if (g_n_sysctls == 0) { status_emit("err: not configured"); return; }
  if (g_running)        { status_emit("err: already running"); return; }
  g_write_idx = 0;
  g_start_ns = now_ns();
  g_running = true;
  status_emit("ok");
}

static void dump_bin(const char *path, const void *buf, size_t bytes) {
  FILE *f = fopen(path, "wb");
  fwrite(buf, 1, bytes, f);
  fclose(f);
}

static void do_stop(void) {
  g_running = false;
  if (g_write_idx == 0) {
    status_emit("err: no samples");
    return;
  }

  size_t n = g_write_idx;
  size_t bytes = n * sizeof(uint64_t);
  char path[PATH_MAX];

  snprintf(path, sizeof(path), "%s/t_ns.bin", g_out_dir);
  dump_bin(path, g_t_ns, bytes);
  for (size_t k = 0; k < g_n_sysctls; k++) {
    snprintf(path, sizeof(path), "%s/%s", g_out_dir, g_sysctls[k].filename);
    dump_bin(path, g_sysctls[k].buf, bytes);
  }
  g_write_idx = 0;
  status_emit("samples=%zu", n);
}

static int dispatch(const char *line) {
  char op[64] = {0};
  char rest[448] = {0};
  sscanf(line, "%63s %447[^\n]", op, rest);

  if (op[0] == '\0' || op[0] == '#') return 0;

  if (strcmp(op, "configure") == 0) {
    char path[256] = {0};
    size_t bufsamples = 0;
    if (sscanf(rest, "%255s %zu", path, &bufsamples) != 2) {
      status_emit("err: usage: configure <sysctl_list> <samples>");
      return 0;
    }
    do_configure(path, bufsamples);
  } else if (strcmp(op, "start") == 0) {
    do_start();
  } else if (strcmp(op, "stop") == 0) {
    do_stop();
  } else if (strcmp(op, "quit") == 0) {
    g_running = false;
    return 1;
  } else {
    status_emit("err: unknown command: %s", op);
  }
  return 0;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);

  if (argc < 2) {
    fprintf(stderr, "usage: %s <runtime_dir> [margin_mb]\n", argv[0]);
    return 1;
  }
  const char *runtime_dir = argv[1];
  int margin_mb = (argc > 2) ? atoi(argv[2]) : MARGIN_MB_DEFAULT;

  snprintf(g_out_dir,    sizeof(g_out_dir),    "%s/out",    runtime_dir);
  snprintf(g_cmd_path,   sizeof(g_cmd_path),   "%s/cmd",    runtime_dir);
  snprintf(g_status_path,sizeof(g_status_path),"%s/status", runtime_dir);

  mkdir(runtime_dir, 0755);
  mkdir(g_out_dir,   0755);
  unlink(g_cmd_path);
  unlink(g_status_path);
  mkfifo(g_cmd_path,    0644);
  mkfifo(g_status_path, 0644);

  pin_perf_core(ATTACKER_CORE_TAG);

  setup_pressure(&g_pressure, get_phys_mem(), margin_mb,
                 CHURN_WINDOW_PCT, CHURN_WORKERS, CHURN_CORE_TAG_BASE);
  usleep(PRESSURE_SETTLE_US);

  int cmd_fd = open(g_cmd_path, O_RDWR);
  g_cmd      = fdopen(cmd_fd, "r");
  g_status   = fdopen(open(g_status_path, O_RDWR), "w");
  setvbuf(g_cmd,    NULL, _IONBF, 0);  /* keep poll() and fgets() in sync */
  setvbuf(g_status, NULL, _IOLBF, 0);

  fprintf(stderr, "[info] tracer ready: %s\n", runtime_dir);

  char line[512];
  bool quit = false;
  while (!quit) {
    /* Busy-poll while running: capture as fast as the syscall path allows,
       only check the cmd FIFO non-blockingly each iteration so stop is responsive
       (poll(0) is a syscall, not a yield). When idle, block forever. */
    struct pollfd pfd = {.fd = cmd_fd, .events = POLLIN};
    poll(&pfd, 1, g_running ? 0 : -1);
    if (pfd.revents & POLLIN) {
      if (!fgets(line, sizeof(line), g_cmd)) break;
      if (dispatch(line)) quit = true;
    }
    if (g_running) capture_sample();
  }

  teardown_pressure(&g_pressure);
  free_config();
  fclose(g_status);
  fclose(g_cmd);
  unlink(g_cmd_path);
  unlink(g_status_path);
  return 0;
}
