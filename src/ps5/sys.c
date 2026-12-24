/* Copyright (C) 2024 John Törnblom

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/syscall.h>
#include <sys/sysctl.h>

#include <ps5/kernel.h>

#include "args.h"
#include "elfldr.h"
#include "sys.h"


typedef struct notify_request {
  char useless1[45];
  char message[3075];
} notify_request_t;


int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);


/**
 * Find the pid of a process with the given name.
 **/
static pid_t
sys_find_pid(const char* name) {
  int mib[4] = {1, 14, 8, 0};
  pid_t mypid = getpid();
  pid_t pid = -1;
  size_t buf_size;
  uint8_t* buf;

  if(sysctl(mib, 4, 0, &buf_size, 0, 0)) {
    perror("sysctl");
    return -1;
  }

  if(!(buf=malloc(buf_size))) {
    perror("malloc");
    return -1;
  }

  if(sysctl(mib, 4, buf, &buf_size, 0, 0)) {
    perror("sysctl");
    free(buf);
    return -1;
  }

  uint8_t* end = buf + buf_size;
  for(uint8_t* ptr=buf; ptr < end;) {
    size_t left = (size_t)(end-ptr);
    int ki_structsize = *(int*)ptr;
    pid_t ki_pid;
    char* ki_tdname;

    if(ki_structsize < 448 || (size_t)ki_structsize > left) {
      break;
    }
    ki_pid = *(pid_t*)&ptr[72];
    ki_tdname = (char*)&ptr[447];
    if(!memchr(ki_tdname, 0, (size_t)ki_structsize-447)) {
      ptr += ki_structsize;
      continue;
    }
    ptr += ki_structsize;
    if(!strcmp(name, ki_tdname) && ki_pid != mypid) {
      pid = ki_pid;
    }
  }

  free(buf);

  return pid;
}


int
sys_launch_payload(const char* cwd, uint8_t* elf, size_t elf_size,
                   const char* args, const char* env) {
  char* args_copy = 0;
  char* env_copy = 0;
  char* argv[255];
  char* envp[255];
  int fds[2];
  pid_t pid;

  if(!cwd) {
    cwd = "/";
  }
  if(!args) {
    args = "";
  }
  if(!env) {
    env = "";
  }

  if(pipe(fds) == -1) {
    perror("pipe");
    return -1;
  }

  if(!(args_copy=strdup(args)) || !(env_copy=strdup(env))) {
    perror("strdup");
    free(args_copy);
    free(env_copy);
    close(fds[0]);
    close(fds[1]);
    return -1;
  }

  args_split(args_copy, argv, 255);
  args_split(env_copy, envp, 255);
  pid = elfldr_spawn(cwd, fds[1], elf, elf_size, argv, envp);

  free(args_copy);
  free(env_copy);
  close(fds[1]);

  if(pid < 0) {
    close(fds[0]);
    return -1;
  }

  return fds[0];
}


static int
sys_notify_address(const char* prefix, int port) {
  char ip[INET_ADDRSTRLEN] = "127.0.0.1";
  notify_request_t req;
  struct ifaddrs* ifaddr;

  if(getifaddrs(&ifaddr) == -1) {
    perror("getifaddrs");
    return -1;
  }

  // Enumerate all AF_INET IPs
  for(struct ifaddrs* ifa=ifaddr; ifa!=NULL; ifa=ifa->ifa_next) {
    if(ifa->ifa_addr == NULL) {
      continue;
    }

    if(ifa->ifa_addr->sa_family != AF_INET) {
      continue;
    }

    // skip localhost
    if(!strncmp("lo", ifa->ifa_name, 2)) {
      continue;
    }

    struct sockaddr_in* in = (struct sockaddr_in*)ifa->ifa_addr;
    inet_ntop(AF_INET, &(in->sin_addr), ip, sizeof(ip));

    // skip interfaces without an ip
    if(!strncmp("0.", ip, 2)) {
      continue;
    }
  }

  freeifaddrs(ifaddr);

  memset(&req, 0, sizeof(req));
  snprintf(req.message, sizeof(req.message), "%s %s:%d", prefix, ip, port);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
  printf("%s %s:%d\n", prefix, ip, port);

  return 0;
}


__attribute__((constructor)) static void
sys_init(void) {
  pid_t pid;

  syscall(SYS_thr_set_name, -1, "websrv.elf");

  while((pid=sys_find_pid("websrv.elf")) > 0) {
    if(kill(pid, SIGKILL)) {
      perror("kill");
      break;
    }
    sleep(1);
  }

  kernel_set_ucred_authid(-1, 0x4801000000000013L);

  sys_notify_address("Serving HTTP on", 8080);
}
