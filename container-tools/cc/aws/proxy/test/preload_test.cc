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

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <resolv.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/vm_sockets.h>

namespace {

int GetSocketDomain(int fd) {
  int domain = -1;
  socklen_t len = sizeof(domain);
  EXPECT_EQ(getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len), 0);
  return domain;
}

}  // namespace

class PreloadSyscallTest : public ::testing::Test {
 protected:
  void SetUp() override {
    fd_ = socket(AF_VSOCK, SOCK_STREAM, 0);
    ASSERT_GT(fd_, 0);
  }

  void TearDown() override { close(fd_); }

  int fd_;
};

// Test that we can call ioctl(FIONREAD) on a VSOCK socket.
TEST_F(PreloadSyscallTest, ioctl) {
  int sz = 0;

  int rc = ioctl(fd_, FIONREAD, &sz);

  EXPECT_EQ(rc, 0);
  EXPECT_EQ(sz, 0);
}

// Test that we can call getsockopt(SOL_TCP/IPPROTO_TCP) on a VSOCK socket.
TEST_F(PreloadSyscallTest, getsockopt) {
  int val = 0;
  socklen_t sz = 0;

  int rc = getsockopt(fd_, SOL_TCP, TCP_NODELAY, &val, &sz);
  EXPECT_EQ(rc, 0);

  rc = getsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &val, &sz);
  EXPECT_EQ(rc, 0);
}

TEST_F(PreloadSyscallTest, setsockopt) {
  int val = 1;

  int rc = setsockopt(fd_, SOL_TCP, TCP_NODELAY, &val, sizeof(val));
  EXPECT_EQ(rc, 0);

  rc = setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &val, sizeof(val));
  EXPECT_EQ(rc, 0);
}

TEST(PreloadLoopbackDnsTest, ConnectToLoopbackDnsStaysInet) {
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  ASSERT_GE(fd, 0);

  sockaddr_in dns_addr{};
  dns_addr.sin_family = AF_INET;
  dns_addr.sin_port = htons(53);
  ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &dns_addr.sin_addr), 1);

  // Connecting to loopback port 53 must stay an IPv4 socket instead of
  // converting to vsock, regardless of whether port 53 is listening.
  (void)connect(fd, reinterpret_cast<const sockaddr*>(&dns_addr),
                sizeof(dns_addr));

  EXPECT_EQ(GetSocketDomain(fd), AF_INET);
  close(fd);
}

TEST(PreloadLoopbackDnsTest, EpollCtlConvertsIdleAndPreservesActiveTcp) {
  int epfd = epoll_create1(EPOLL_CLOEXEC);
  ASSERT_GE(epfd, 0);

  // Unconnected socket converts to vsock.
  int idle_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(idle_fd, 0);
  epoll_event ev{};
  ev.events = EPOLLOUT;
  ASSERT_EQ(epoll_ctl(epfd, EPOLL_CTL_ADD, idle_fd, &ev), 0);
  EXPECT_EQ(GetSocketDomain(idle_fd), AF_VSOCK);
  close(idle_fd);

  // Listening and connected loopback TCP sockets must stay IPv4 on epoll add.
  int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(listener, 0);
  sockaddr_in bind_addr{};
  bind_addr.sin_family = AF_INET;
  bind_addr.sin_port = 0;
  ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &bind_addr.sin_addr), 1);
  ASSERT_EQ(syscall(SYS_bind, listener,
                    reinterpret_cast<const sockaddr*>(&bind_addr),
                    sizeof(bind_addr)),
            0);
  ASSERT_EQ(syscall(SYS_listen, listener, 4), 0);

  sockaddr_in bound_addr{};
  socklen_t bound_len = sizeof(bound_addr);
  ASSERT_EQ(getsockname(listener, reinterpret_cast<sockaddr*>(&bound_addr),
                        &bound_len),
            0);

  ev.events = EPOLLIN;
  ASSERT_EQ(epoll_ctl(epfd, EPOLL_CTL_ADD, listener, &ev), 0);
  EXPECT_EQ(GetSocketDomain(listener), AF_INET);

  int client = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  ASSERT_GE(client, 0);
  long rc = syscall(SYS_connect, client,
                    reinterpret_cast<const sockaddr*>(&bound_addr),
                    sizeof(bound_addr));
  ASSERT_TRUE(rc == 0 || errno == EINPROGRESS);

  ev.events = EPOLLOUT;
  ASSERT_EQ(epoll_ctl(epfd, EPOLL_CTL_ADD, client, &ev), 0);
  EXPECT_EQ(GetSocketDomain(client), AF_INET);

  close(client);
  close(listener);
  close(epfd);
}
