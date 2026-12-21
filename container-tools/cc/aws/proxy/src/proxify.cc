// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <linux/limits.h>

#include <chrono>
#include <iostream>
#include <memory>
#include <string>
#include <thread>

static constexpr char lib[] = "libproxy_preload.so";
static constexpr char socket_vendor[] = "socket_vendor";
static constexpr char dns_forwarder[] = "dns_forwarder";
static constexpr char resolv_conf_path[] = "/etc/resolv.conf";
static constexpr uint16_t kDnsPort = 53;
static constexpr int kDnsReadyTimeoutMs = 500;

// Route DNS through the in-enclave loopback forwarder on 127.0.0.1:53 so
// glibc 2.34+ internal resolver calls work without relying on LD_PRELOAD.
static const char resolv_conf_content[] =
    "nameserver 127.0.0.1\n"
    "options timeout:2 attempts:2\n";

namespace {

void BringUpLoopbackInterface() {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    std::cerr << "WARNING: cannot open socket to configure lo: "
              << strerror(errno) << std::endl;
    return;
  }
  ifreq ifr = {};
  strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
  if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_UP) == 0) {
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(fd, SIOCSIFFLAGS, &ifr) != 0) {
      std::cerr << "WARNING: cannot bring up lo interface: " << strerror(errno)
                << std::endl;
    }
  }
  close(fd);
}

bool IsLoopbackDnsListening() {
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return false;
  }
  sockaddr_in addr = {
      .sin_family = AF_INET,
      .sin_port = htons(kDnsPort),
      .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)},
  };

  bool ready = false;
  if (int rc =
          connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
      rc == 0) {
    ready = true;
  } else if (errno == EINPROGRESS) {
    pollfd pfd = {
        .fd = fd,
        .events = POLLOUT,
        .revents = 0,
    };
    if (poll(&pfd, 1, 50) > 0) {
      int err = 0;
      socklen_t err_len = sizeof(err);
      if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len) == 0 &&
          err == 0) {
        ready = true;
      }
    }
  }
  close(fd);
  return ready;
}

bool WaitForLoopbackDns(int timeout_ms) {
  auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (std::chrono::steady_clock::now() < deadline) {
    if (IsLoopbackDnsListening()) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  return IsLoopbackDnsListening();
}

enum class ResolvConfResult { kOk, kKeepExisting, kError };

ResolvConfResult WriteResolvConf() {
  // Remove any existing file or dangling symlink; ignore EBUSY on bind mounts.
  int unlink_err = 0;
  if (unlink(resolv_conf_path) != 0) {
    unlink_err = errno;
    if ((unlink_err == EACCES || unlink_err == EPERM || unlink_err == EROFS) &&
        access(resolv_conf_path, F_OK) == 0) {
      std::cerr << "WARNING: cannot replace " << resolv_conf_path << ": "
                << strerror(unlink_err) << "; keeping existing file."
                << std::endl;
      return ResolvConfResult::kKeepExisting;
    }
  }
  const bool created_fresh = (unlink_err == 0 || unlink_err == ENOENT);
  int f = open(resolv_conf_path, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW,
               S_IWUSR | S_IRUSR | S_IRGRP | S_IROTH);
  if (f < 0) {
    int open_err = errno;
    if ((open_err == EACCES || open_err == EPERM || open_err == EROFS) &&
        access(resolv_conf_path, F_OK) == 0) {
      std::cerr << "WARNING: cannot update " << resolv_conf_path << ": "
                << strerror(open_err) << "; keeping existing file."
                << std::endl;
      return ResolvConfResult::kKeepExisting;
    }
    std::cerr << "ERROR: cannot open " << resolv_conf_path << ": "
              << strerror(open_err) << std::endl;
    return ResolvConfResult::kError;
  }
  // Write the file, excluding the null terminator at end.
  constexpr ssize_t kContentLen = sizeof(resolv_conf_content) - 1;
  ssize_t written = 0;
  while (written < kContentLen) {
    ssize_t r = write(f, resolv_conf_content + written, kContentLen - written);
    if (r < 0) {
      if (errno == EINTR) {
        continue;
      }
      int write_err = errno;
      close(f);
      if (created_fresh) {
        unlink(resolv_conf_path);
      }
      std::cerr << "ERROR: cannot write " << resolv_conf_path << ": "
                << strerror(write_err) << std::endl;
      return ResolvConfResult::kError;
    }
    written += r;
  }
  if (close(f) != 0) {
    int close_err = errno;
    if (created_fresh) {
      unlink(resolv_conf_path);
    }
    std::cerr << "ERROR: cannot close " << resolv_conf_path << ": "
              << strerror(close_err) << std::endl;
    return ResolvConfResult::kError;
  }
  return ResolvConfResult::kOk;
}

}  // namespace

int main(int argc, char* argv[]) {
  std::string exe = argv[0];
  if (argc < 2) {
    std::cerr << "Usage: " << exe << " app_to_execute" << std::endl;
    return -1;
  }
  // Get current process's executable file path by reading link /proc/[pid]/exe
  int my_pid = getpid();
  std::string proc_exe_path =
      std::string("/proc/") + std::to_string(my_pid) + "/exe";
  auto my_path = std::make_unique<char[]>(PATH_MAX);
  ssize_t sz = readlink(proc_exe_path.c_str(), my_path.get(), PATH_MAX);
  if (sz < 0) {
    std::cerr << "ERROR: cannot access " << proc_exe_path << ": "
              << strerror(errno) << std::endl;
    return -1;
  }
  // Get the dir name of the executable.
  std::string dir_name = dirname(my_path.get());
  // Here we assume the preload lib is in the same directory.
  std::string lib_path = dir_name + "/" + lib;
  if (access(lib_path.c_str(), F_OK) != 0) {
    std::cerr << "ERROR: Cannot access " << lib_path << ": " << strerror(errno)
              << std::endl;
    return -1;
  }
  std::string socket_vendor_path = dir_name + "/" + socket_vendor;
  if (access(socket_vendor_path.c_str(), F_OK) != 0) {
    std::cerr << "ERROR: Cannot access " << socket_vendor_path << ": "
              << strerror(errno) << std::endl;
    return -1;
  }
  std::string dns_forwarder_path = dir_name + "/" + dns_forwarder;
  if (access(dns_forwarder_path.c_str(), F_OK) != 0) {
    std::cerr << "ERROR: Cannot access " << dns_forwarder_path << ": "
              << strerror(errno) << std::endl;
    return -1;
  }
  // Run the socket_vendor. If there's already a running socket_vendor, this
  // will end with a benign failure.
  if (fork() == 0) {
    daemon(1, 1);
    execl(socket_vendor_path.c_str(), socket_vendor_path.c_str(), nullptr);
    exit(1);
  }
  // Bring up loopback and start the local DNS forwarder before LD_PRELOAD is
  // enabled so it binds 127.0.0.1:53 and dials vsock directly.
  BringUpLoopbackInterface();
  bool dns_ready = IsLoopbackDnsListening();
  if (!dns_ready) {
    if (fork() == 0) {
      daemon(1, 1);
      execl(dns_forwarder_path.c_str(), dns_forwarder_path.c_str(), nullptr);
      _exit(1);
    }
    dns_ready = WaitForLoopbackDns(kDnsReadyTimeoutMs);
  }
  if (setenv("LD_PRELOAD", lib_path.c_str(), 1)) {
    std::cerr << "ERROR: cannot set LD_PRELOAD: " << strerror(errno)
              << std::endl;
    return -1;
  }
  if (dns_ready) {
    if (WriteResolvConf() == ResolvConfResult::kError) {
      return -1;
    }
  } else if (access(resolv_conf_path, F_OK) != 0) {
    std::cerr << "ERROR: local DNS forwarder did not start on port 53 and "
                 "/etc/resolv.conf is missing."
              << std::endl;
    return -1;
  } else {
    std::cerr << "WARNING: local DNS forwarder did not start on port 53; "
                 "keeping existing /etc/resolv.conf."
              << std::endl;
  }
  // Execute!
  execvp(argv[1], &argv[1]);
  // If execution reaches here, above call has failed.
  std::cerr << "ERROR: cannot execute " << argv[1] << ": " << strerror(errno)
            << std::endl;
  return -1;
}
