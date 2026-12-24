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

#include "args.h"


int
args_split(char* args, char* argv[], size_t size) {
  size_t argc = 0;
  char* ptr = args;

  if(!args || !argv || !size) {
    return 0;
  }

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
