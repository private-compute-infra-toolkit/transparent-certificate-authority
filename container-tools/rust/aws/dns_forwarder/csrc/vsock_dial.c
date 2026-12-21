/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define _POSIX_C_SOURCE 200809L

#include "rust/aws/dns_forwarder/csrc/vsock_dial.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <linux/vm_sockets.h>

static int64_t monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1'000'000);
}

static int close_and_fail(int fd, int err) {
  close(fd);
  errno = err;
  return -1;
}

int pcit_vsock_dial(uint32_t cid, uint32_t port, int timeout_ms) {
  if (timeout_ms <= 0) {
    errno = EINVAL;
    return -1;
  }

  // Open a non-blocking vsock stream socket so connect can be bounded by the
  // caller's deadline.
  int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) {
    return -1;
  }

  struct sockaddr_vm addr = {
      .svm_family = AF_VSOCK,
      .svm_port = port,
      .svm_cid = cid,
  };

  int64_t deadline = monotonic_ms() + (int64_t)timeout_ms;
  int rc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
  if (rc < 0) {
    if (errno != EINPROGRESS) {
      return close_and_fail(fd, errno);
    }

    // Wait for the non-blocking connect to complete, retrying poll on signal
    // interrupts until the connect deadline expires.
    for (;;) {
      int64_t remaining = deadline - monotonic_ms();
      if (remaining <= 0) {
        return close_and_fail(fd, ETIMEDOUT);
      }
      struct pollfd pfd = {
          .fd = fd,
          .events = POLLOUT,
          .revents = 0,
      };

      int poll_rc = poll(&pfd, 1, (int)remaining);
      if (poll_rc < 0) {
        if (errno == EINTR) {
          continue;
        }
        return close_and_fail(fd, errno);
      }
      if (poll_rc == 0) {
        return close_and_fail(fd, ETIMEDOUT);
      }
      break;
    }

    // Verify whether the asynchronous connect succeeded or failed.
    int so_err = 0;
    socklen_t so_err_len = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_err_len) < 0) {
      return close_and_fail(fd, errno);
    }
    if (so_err != 0) {
      return close_and_fail(fd, so_err);
    }
  }

  // Restore blocking mode for normal stream reads and writes.
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
    return close_and_fail(fd, errno);
  }

  // Apply matching receive and send timeouts to bound subsequent I/O.
  struct timeval tv = {
      .tv_sec = timeout_ms / 1000,
      .tv_usec = (timeout_ms % 1000) * 1000,
  };
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
    return close_and_fail(fd, errno);
  }

  return fd;
}
