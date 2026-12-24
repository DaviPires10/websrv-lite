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

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/stat.h>

#include "sys.h"


static int
args_split(char* args, char* argv[], size_t size) {
  size_t argc = 0;
  char* ptr = args;

  while(*ptr && argc+1 < size) {
    char* arg;
    char* out;
    int escape = 0;

    while(*ptr == ' ') {
      ptr++;
    }
    if(!*ptr) {
      break;
    }

    arg = out = ptr;
    while(*ptr && (escape || *ptr != ' ')) {
      if(!escape && *ptr == '\\') {
        escape = 1;
        ptr++;
        continue;
      }
      escape = 0;
      *out++ = *ptr++;
    }
    if(*ptr) {
      ptr++;
    }
    *out = 0;
    argv[argc++] = arg;
  }

  argv[argc] = 0;
  return (int)argc;
}


int
sys_launch_payload(const char* cwd, uint8_t* elf, size_t elf_size,
                   const char* args, const char* env) {
  char filename[] = "/tmp/websrv-XXXXXX";
  char* argv[256] = {0};
  char* parsed;
  FILE* file;
  int fds[2];
  int syncfd[2];
  int fd;
  pid_t pid;

  (void)env;

  if((fd=mkstemp(filename)) < 0) {
    return -1;
  }
  if((file=fdopen(fd, "wb"))) {
    if(fwrite(elf, elf_size, 1, file) != 1) {
      fclose(file);
      unlink(filename);
      return -1;
    }
    fclose(file);
  } else {
    close(fd);
    unlink(filename);
    return -1;
  }

  chmod(filename, 0700);

  if(!(parsed=strdup(args ? args : ""))) {
    unlink(filename);
    return -1;
  }
  argv[0] = filename;
  args_split(parsed, argv+1, 255);

  if(pipe(fds)) {
    free(parsed);
    unlink(filename);
    return -1;
  }
  if(pipe(syncfd)) {
    close(fds[0]);
    close(fds[1]);
    free(parsed);
    unlink(filename);
    return -1;
  }
  fcntl(syncfd[1], F_SETFD, FD_CLOEXEC);

  if((pid=fork()) == 0) {
    close(fds[0]);
    close(syncfd[0]);
    dup2(fds[1], STDOUT_FILENO);
    dup2(fds[1], STDERR_FILENO);
    close(fds[1]);
    if(cwd && chdir(cwd)) {
      _exit(127);
    }
    execv(filename, argv);
    _exit(127);
  }

  close(fds[1]);
  close(syncfd[1]);
  if(pid > 0) {
    char byte;
    while(read(syncfd[0], &byte, 1) < 0 && errno == EINTR) {}
  }
  close(syncfd[0]);
  free(parsed);
  unlink(filename);

  if(pid < 0) {
    close(fds[0]);
    return -1;
  }

  return fds[0];
}
