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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/stat.h>

#include "sys.h"


int
sys_launch_payload(const char* cwd, uint8_t* elf, size_t elf_size,
                   const char* args, const char* env) {
  char filename[] = "/tmp/websrv-XXXXXX";
  char cmd[512];
  FILE* file;
  FILE* pipe;
  int fd;

  (void)env;
  (void)cwd;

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

  if(!args) {
    args = "";
  }
  snprintf(cmd, sizeof(cmd), "%s %s; rm -f %s", filename, args, filename);

  if(!(pipe=popen(cmd, "r"))) {
    unlink(filename);
    return -1;
  }

  return fileno(pipe);
}
