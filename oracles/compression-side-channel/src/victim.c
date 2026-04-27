/* victim.c — Standalone victim for cross-process attack. */

#include <assert.h>
#include <string.h>
#include <sys/mman.h>
#include "wkdm/wkdm.h"
#include "common.h"
#include "protocol.h"

int main(int argc, char** argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  setvbuf(stderr, NULL, _IONBF, 0);

  if (argc < 2) {
    LOG_ERROR("Usage: %s <secret_hex>\n", argv[0]);
    return 1;
  }

  uint32_t secret = (uint32_t)strtoul(argv[1], NULL, 0);
  uint32_t* page = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);

  memset(page, 0, PAGE_SZ);
  page[VICTIM_POS] = secret;

  LOG_PHASE("Victim ready: pid=%d secret=0x%08X page=%p\n", getpid(), secret, (void*)page);
  LOG_RESULT("VICTIM_PID=%d\n", getpid());

  int server = victim_listen(DEFAULT_SOCKET_PATH, 1);
  int client = victim_accept_client(server);

  while (1) {
    uint16_t nwords;
    uint8_t ack = 1;
    // Get write size
    if (victim_read_full(client, &nwords, sizeof(nwords)) < 0) {
      break;
    }
    // Check it does not overlap with the secret
    assert(nwords > 0 && nwords <= VICTIM_POS);
    // Do the write
    if (victim_read_full(client, page, (size_t)nwords * sizeof(uint32_t)) < 0) {
      break;
    }

    write(client, &ack, 1);
  }

  close(server);
  close(client);
  unlink(DEFAULT_SOCKET_PATH);
  munmap(page, PAGE_SZ);
  return 0;
}
