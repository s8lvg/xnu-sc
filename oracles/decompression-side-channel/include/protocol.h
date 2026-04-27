#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Victim protocol over AF_UNIX stream socket:
 *   request: [uint16_t word_count][word_count * uint32_t prefix words]
 *   response: [uint8_t ack]
 *
 * Extended protocol (victim_decomp): word_count == 0 is a READ trigger —
 * victim touches its page to force decompression, then sends ack.
 */

#define DEFAULT_SOCKET_PATH "/tmp/wkdm-disclosure.sock"
#define PROTOCOL_MAX_PREFIX_WORDS 2048

/* Attacker-side helpers. */
static inline int protocol_write_all(int fd, const void* buf, size_t len) {
  const uint8_t* p = (const uint8_t*)buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n <= 0) {
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static inline int attacker_connect(const char* path) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }

  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

  if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
    close(fd);
    return -1;
  }

  return fd;
}

/* Send a read-trigger (nwords=0): victim touches its page to force decompression. */
static inline int attacker_send_read_trigger(int fd) {
  uint16_t nwords = 0;
  if (protocol_write_all(fd, &nwords, sizeof(nwords)) < 0) {
    return -1;
  }
  uint8_t ack;
  if (read(fd, &ack, 1) != 1) {
    return -1;
  }
  return 0;
}

static inline int attacker_send_prefix(int fd, const uint32_t* words, uint16_t nwords) {
  /* Fixed-size buffer: 2-byte header + up to PROTOCOL_MAX_PREFIX_WORDS words (max ~8 KB). */
  uint8_t req[sizeof(uint16_t) + PROTOCOL_MAX_PREFIX_WORDS * sizeof(uint32_t)];
  size_t req_len = sizeof(uint16_t) + (size_t)nwords * sizeof(uint32_t);

  if (nwords > PROTOCOL_MAX_PREFIX_WORDS) {
    return -1;
  }

  memcpy(req, &nwords, sizeof(nwords));
  memcpy(req + sizeof(nwords), words, (size_t)nwords * sizeof(uint32_t));

  if (protocol_write_all(fd, req, req_len) < 0) {
    return -1;
  }

  uint8_t ack;
  if (read(fd, &ack, 1) != 1) {
    return -1;
  }

  return 0;
}

/* Victim-side helpers. */
static inline int victim_listen(const char* path, int backlog) {
  unlink(path);

  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }

  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

  if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
    close(fd);
    unlink(path);
    return -1;
  }

  if (listen(fd, backlog) < 0) {
    close(fd);
    unlink(path);
    return -1;
  }

  return fd;
}

static inline int victim_accept_client(int server_fd) { return accept(server_fd, NULL, NULL); }

static inline int victim_read_full(int fd, void* buf, size_t len) {
  uint8_t* p = (uint8_t*)buf;
  while (len > 0) {
    ssize_t n = read(fd, p, len);
    if (n <= 0) {
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

#endif /* PROTOCOL_H */
