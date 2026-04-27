/* victim_decomp.c — Victim for cross-UID decompression-oracle attack.
 *
 * Differences from victim.c:
 *   1. Prints VICTIM_PAGE=0x<addr> so the attacker can pass it on the command
 *      line without needing proc_pidinfo to enumerate regions.
 *   2. Handles the extended protocol: word_count == 0 is a READ trigger —
 *      the victim reads one word from its page, causing the kernel to
 *      decompress the page if it is currently compressed.
 */

#include <assert.h>
#include <string.h>
#include <sys/mman.h>
#include "wkdm/wkdm.h"
#include "common.h"
#include "protocol.h"

#define VICTIM_PAGE_PROT (PROT_READ | PROT_WRITE)
#define VICTIM_PAGE_FLAGS (MAP_ANON | MAP_PRIVATE)

int main(int argc, char** argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  setvbuf(stderr, NULL, _IONBF, 0);

  if (argc < 2) {
    LOG_ERROR("Usage: %s <secret_hex>\n", argv[0]);
    return 1;
  }

  uint32_t secret = (uint32_t)strtoul(argv[1], NULL, 0);
  uint32_t* page = mmap(NULL, PAGE_SZ, VICTIM_PAGE_PROT, VICTIM_PAGE_FLAGS, -1, 0);

  memset(page, 0, PAGE_SZ);
  page[VICTIM_POS] = secret;

  LOG_PHASE("Victim ready: pid=%d secret=0x%08X page=%p\n", getpid(), secret, (void*)page);
  /* Announce page address so the cross-UID attacker can target it. */
  LOG_RESULT("VICTIM_PID=%d\n", getpid());
  LOG_RESULT("VICTIM_PAGE=0x%llx\n", (unsigned long long)(uintptr_t)page);

  int server = victim_listen(DEFAULT_SOCKET_PATH, 1);

  while (1) {
    int client = victim_accept_client(server);
    if (client < 0) break;

    while (1) {
      uint16_t nwords;
      uint8_t ack = 1;

      if (victim_read_full(client, &nwords, sizeof(nwords)) < 0) {
        break;
      }

      if (nwords == 0) {
        /*
         * READ trigger: access the page so the kernel decompresses it.
         * A volatile load prevents the compiler from optimising away the read.
         */
        volatile uint32_t dummy = page[VICTIM_POS];
        (void)dummy;
      } else {
        assert(nwords <= VICTIM_POS);
        if (victim_read_full(client, page, (size_t)nwords * sizeof(uint32_t)) < 0) {
          break;
        }
      }

      write(client, &ack, 1);
    }

    close(client);
  }

  close(server);
  unlink(DEFAULT_SOCKET_PATH);
  munmap(page, PAGE_SZ);
  return 0;
}
