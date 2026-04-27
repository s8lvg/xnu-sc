/*
 * SVP side-channel victim.
 *
 * Allocates a page and fills it with one of three patterns based on
 * a command received over a Unix socket:
 *   'z' → zero page (all 0x00000000)
 *   's' → single-value page (all 0xDEADBEEF)
 *   'n' → normal page (incompressible mixed data)
 *   'q' → quit
 *
 * On connect, sends its PID and the page address so the attacker can
 * poll residency via proc_pidinfo. After filling, touches the page
 * to ensure residency, then signals the attacker.
 */

#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "wkdm.h"
#include "common.h"

#define SOCK_PATH "/tmp/svp_sc.sock"

int main(void) {
  pin_perf_core(1);

  /* Allocate victim page. */
  uint32_t *page = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                        MAP_ANON | MAP_PRIVATE, -1, 0);
  if (page == MAP_FAILED) {
    perror("mmap");
    return 1;
  }

  /* Touch to fault in. */
  memset(page, 0, PAGE_SZ);

  /* Set up Unix socket server. */
  int srv = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un addr = {0};
  addr.sun_family = AF_UNIX;
  strlcpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path));
  unlink(SOCK_PATH);

  if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
      listen(srv, 1) < 0) {
    perror("bind/listen");
    return 1;
  }

  pid_t my_pid = getpid();
  uint64_t page_addr = (uint64_t)(uintptr_t)page;
  LOG_INFO("victim: listening on %s (pid %d, page 0x%llx)\n",
           SOCK_PATH, my_pid, (unsigned long long)page_addr);

  int conn = accept(srv, NULL, NULL);
  if (conn < 0) {
    perror("accept");
    return 1;
  }
  LOG_INFO("victim: attacker connected\n");

  /* Send PID and page address to attacker. */
  write(conn, &my_pid, sizeof(my_pid));
  write(conn, &page_addr, sizeof(page_addr));

  char cmd;
  while (read(conn, &cmd, 1) == 1) {
    if (cmd == 'q') {
      LOG_INFO("victim: quit\n");
      break;
    }

    /* Release previous page content so it gets evicted. */
    madvise(page, PAGE_SZ, MADV_DONTNEED);

    /* Fill page based on command. */
    switch (cmd) {
    case 'z':
      memset(page, 0, PAGE_SZ);
      break;
    case 's':
      for (int i = 0; i < WORDS_PER_PAGE; i++)
        page[i] = 0xDEADBEEF;
      break;
    case 'n':
      for (int i = 0; i < WORDS_PER_PAGE; i++)
        page[i] = 0x80000000 | ((uint32_t)(i + 1) << 10);
      break;
    default:
      LOG_WARN("victim: unknown cmd '%c'\n", cmd);
      continue;
    }

    /* Ensure page is resident. */
    volatile uint32_t sink = page[0];
    (void)sink;

    /* Signal attacker: page is ready. */
    char ack = 'r';
    write(conn, &ack, 1);
  }

  close(conn);
  close(srv);
  unlink(SOCK_PATH);
  munmap(page, PAGE_SZ);
  return 0;
}
