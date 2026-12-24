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

#include "elfldr.h"
#include "notify.h"
#include "sys.h"


/**
 * Split an escaped, space separated argument string.
 **/
static int
args_split(const char* args, char** argv, size_t size) {
  size_t argc = 0;

  memset(argv, 0, size*sizeof(char*));
  if(!args) {
    return 0;
  }

  while(*args && argc+1 < size) {
    const char* ptr = args;
    size_t len = 0;
    int escape = 0;
    char* arg;

    while(*args == ' ') {
      args++;
    }
    if(!*args) {
      break;
    }

    ptr = args;
    while(*ptr && (escape || *ptr != ' ')) {
      if(!escape && *ptr == '\\') {
        escape = 1;
        ptr++;
        continue;
      }
      escape = 0;
      len++;
      ptr++;
    }

    if(!(arg=malloc(len+1))) {
      break;
    }

    escape = 0;
    len = 0;
    while(*args && (escape || *args != ' ')) {
      if(!escape && *args == '\\') {
        escape = 1;
        args++;
        continue;
      }
      escape = 0;
      arg[len++] = *args++;
    }
    arg[len] = 0;
    argv[argc++] = arg;

    if(*args == ' ') {
      args++;
    }
  }

  return (int)argc;
}


static void
args_free(char** argv, int argc) {
  for(int i=0; i<argc; i++) {
    free(argv[i]);
  }
}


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

  for(uint8_t* ptr=buf; ptr<(buf+buf_size);) {
    int ki_structsize = *(int*)ptr;
    pid_t ki_pid = *(pid_t*)&ptr[72];
    char* ki_tdname = (char*)&ptr[447];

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
  char* argv[255];
  char* envp[255];
  int argc;
  int envc;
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

  printf("launch payload: CWD=%s %s %s\n", cwd, env, args);

  if(pipe(fds) == -1) {
    perror("pipe");
    return -1;
  }

  argc = args_split(args, argv, 255);
  envc = args_split(env, envp, 255);
  pid = elfldr_spawn(cwd, fds[1], elf, elf_size, argv, envp);

  args_free(argv, argc);
  args_free(envp, envc);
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

  notify("%s %s:%d", prefix, ip, port);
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
