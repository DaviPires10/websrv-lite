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

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>

#include "sys.h"
#include "version.h"
#include "websrv.h"


#define HEADER_MAX       16384u
#define BODY_MAX         (64u << 20)
#define FIELD_MAX        65536u
#define CWD_MAX          4095u
#define BOUNDARY_MAX     200u
#define MAX_CONNECTIONS  32
#define IO_TIMEOUT_S     30
#define REQUEST_TIMEOUT_S 120u


static pthread_mutex_t conn_lock = PTHREAD_MUTEX_INITIALIZER;
static int active_connections = 0;


typedef struct request {
  char  method[16];
  char  path[2048];
  char  content_type[256];
  char* body;
  size_t body_len;
} request_t;


static const char*
status_text(unsigned int status) {
  switch(status) {
  case 200: return "OK";
  case 400: return "Bad Request";
  case 404: return "Not Found";
  case 405: return "Method Not Allowed";
  case 408: return "Request Timeout";
  case 411: return "Length Required";
  case 413: return "Payload Too Large";
  case 431: return "Request Header Fields Too Large";
  case 500: return "Internal Server Error";
  case 503: return "Service Unavailable";
  default:  return "Error";
  }
}


static int
send_all(int fd, const void* data, size_t len) {
  const char* ptr = data;

  while(len) {
    ssize_t n = send(fd, ptr, len, 0);

    if(n < 0) {
      if(errno == EINTR) {
        continue;
      }
      return -1;
    }
    if(n == 0) {
      return -1;
    }

    ptr += n;
    len -= (size_t)n;
  }

  return 0;
}


static int
respond(int fd, unsigned int status, const char* type,
        const char* body, size_t len) {
  char head[512];
  int n;

  n = snprintf(head, sizeof(head),
               "HTTP/1.1 %u %s\r\n"
               "Content-Type: %s\r\n"
               "Content-Length: %zu\r\n"
               "Access-Control-Allow-Origin: *\r\n"
               "Connection: close\r\n"
               "\r\n",
               status, status_text(status), type, len);
  if(n < 0 || (size_t)n >= sizeof(head)) {
    return -1;
  }
  if(send_all(fd, head, (size_t)n)) {
    return -1;
  }
  if(len && send_all(fd, body, len)) {
    return -1;
  }

  return 0;
}


static const char*
mem_find(const char* hay, size_t hay_len, const char* needle,
         size_t needle_len) {
  const char* end;

  if(needle_len == 0 || needle_len > hay_len) {
    return 0;
  }

  end = hay + hay_len - needle_len;
  for(; hay<=end; hay++) {
    if(hay[0] == needle[0] && !memcmp(hay, needle, needle_len)) {
      return hay;
    }
  }

  return 0;
}


static void
set_string(char** dst, const char* data, size_t len) {
  char* str = strndup(data, len);

  if(str) {
    free(*dst);
    *dst = str;
  }
}


/*
 * Read one request from the socket. The header buffer may also contain the
 * beginning of the body, which is copied into a separate allocation.
 */
static int
read_request(int fd, request_t* req, char* header) {
  char* end = 0;
  char* line;
  size_t used = 0;
  size_t header_len;
  size_t content_length = 0;
  time_t deadline = time(NULL) + REQUEST_TIMEOUT_S;
  int have_length = 0;

  memset(req, 0, sizeof(*req));

  while(used < HEADER_MAX) {
    ssize_t n;

    if(time(NULL) >= deadline) {
      return 408;
    }
    n = recv(fd, header+used, HEADER_MAX-used, 0);

    if(n < 0) {
      if(errno == EINTR) {
        continue;
      }
      if(errno == EAGAIN || errno == EWOULDBLOCK) {
        return 408;
      }
      return 400;
    }
    if(n == 0) {
      return 400;
    }

    used += (size_t)n;
    header[used] = 0;

    if((end=strstr(header, "\r\n\r\n"))) {
      break;
    }
  }

  if(!end) {
    return 431;
  }

  header_len = (size_t)(end-header) + 4;
  *end = 0;

  if(sscanf(header, "%15s %2047s", req->method, req->path) != 2) {
    return 400;
  }

  if(strcmp(req->method, "GET") && strcmp(req->method, "POST")) {
    return 405;
  }

  if((line=strchr(req->path, '?'))) {
    *line = 0;
  }

  line = strstr(header, "\r\n");
  if(line) {
    line += 2;
  }

  while(line && *line) {
    char* next = strstr(line, "\r\n");
    char* colon;
    char* value;

    if(next) {
      *next = 0;
    }

    if((colon=strchr(line, ':'))) {
      *colon = 0;
      value = colon+1;
      while(*value == ' ' || *value == '\t') {
        value++;
      }

      if(!strcasecmp(line, "Content-Length")) {
        char* tail = 0;
        unsigned long long length;

        if(have_length) {
          return 400;
        }
        length = strtoull(value, &tail, 10);
        if(tail == value || *tail) {
          return 400;
        }
        if(length > BODY_MAX) {
          return 413;
        }
        content_length = (size_t)length;
        have_length = 1;
      } else if(!strcasecmp(line, "Content-Type")) {
        snprintf(req->content_type, sizeof(req->content_type), "%s", value);
      }
    }

    line = next ? next+2 : 0;
  }

  if(!strcmp(req->method, "POST") && !have_length) {
    return 411;
  }

  if(content_length) {
    size_t already = used > header_len ? used-header_len : 0;

    if(!(req->body=malloc(content_length))) {
      return 500;
    }
    req->body_len = content_length;

    if(already > content_length) {
      already = content_length;
    }
    if(already) {
      memcpy(req->body, header+header_len, already);
    }

    while(already < content_length) {
      ssize_t n;

      if(time(NULL) >= deadline) {
        return 408;
      }
      n = recv(fd, req->body+already, content_length-already, 0);

      if(n < 0) {
        if(errno == EINTR) {
          continue;
        }
        if(errno == EAGAIN || errno == EWOULDBLOCK) {
          return 408;
        }
        return 400;
      }
      if(n == 0) {
        return 400;
      }
      already += (size_t)n;
    }
  }

  return 200;
}


static int
get_boundary(const char* type, char* boundary, size_t size) {
  const char* ptr = type;

  while(*ptr) {
    if((ptr == type || ptr[-1] == ';' || ptr[-1] == ' ' || ptr[-1] == '\t') &&
       !strncasecmp(ptr, "boundary=", 9)) {
      const char* value = ptr+9;
      size_t len = 0;

      if(*value == '"') {
        value++;
        while(value[len] && value[len] != '"') {
          len++;
        }
        if(value[len] != '"') {
          return -1;
        }
      } else {
        while(value[len] && value[len] != ';' &&
              value[len] != ' ' && value[len] != '\t') {
          len++;
        }
      }

      if(len == 0 || len >= size || len > BOUNDARY_MAX) {
        return -1;
      }

      memcpy(boundary, value, len);
      boundary[len] = 0;

      return 0;
    }
    ptr++;
  }

  return -1;
}


static void
part_name(const char* headers, size_t len, char* name, size_t size) {
  char block[1024];
  char* ptr;
  size_t copy = len < sizeof(block)-1 ? len : sizeof(block)-1;

  memcpy(block, headers, copy);
  block[copy] = 0;
  name[0] = 0;

  for(ptr=block; (ptr=strstr(ptr, "name=\"")); ptr++) {
    /* Ignore filename="..." which also contains name=" */
    if(ptr > block && (isalnum((unsigned char)ptr[-1]) ||
                       ptr[-1] == '_' || ptr[-1] == '-')) {
      continue;
    }

    ptr += 6;
    copy = 0;
    while(ptr[copy] && ptr[copy] != '"' && copy+1 < size) {
      name[copy] = ptr[copy];
      copy++;
    }
    name[copy] = 0;

    return;
  }
}


/*
 * Extract the few multipart fields websrv needs. Binary parts are referenced
 * directly into the request body; text fields are copied.
 */
static int
multipart_fields(request_t* req, const char* boundary, char** args,
                 char** env, char** cwd, int* pipe, const char** elf,
                 size_t* elf_len) {
  char delim[BOUNDARY_MAX+3];
  char sep[BOUNDARY_MAX+5];
  const char* ptr = req->body;
  size_t delim_len;
  size_t sep_len;

  *args = 0;
  *env = 0;
  *cwd = 0;
  *pipe = 0;
  *elf = 0;
  *elf_len = 0;

  if(!req->body || !req->body_len) {
    return 0;
  }

  snprintf(delim, sizeof(delim), "--%s", boundary);
  snprintf(sep, sizeof(sep), "\r\n--%s", boundary);
  delim_len = strlen(delim);
  sep_len = strlen(sep);

  while((ptr=mem_find(ptr, req->body_len-(size_t)(ptr-req->body),
                      delim, delim_len))) {
    const char* cur = ptr+delim_len;
    const char* headers_end;
    const char* data;
    const char* next;
    size_t left = req->body_len-(size_t)(cur-req->body);
    size_t data_len;
    char name[64];

    if(left >= 2 && cur[0] == '-' && cur[1] == '-') {
      break;
    }
    if(left < 2 || cur[0] != '\r' || cur[1] != '\n') {
      break;
    }
    cur += 2;

    headers_end = mem_find(cur, req->body_len-(size_t)(cur-req->body),
                           "\r\n\r\n", 4);
    if(!headers_end) {
      break;
    }
    data = headers_end+4;

    next = mem_find(data, req->body_len-(size_t)(data-req->body),
                    sep, sep_len);
    if(!next) {
      break;
    }
    data_len = (size_t)(next-data);

    part_name(cur, (size_t)(headers_end-cur), name, sizeof(name));

    if(!strcmp(name, "args")) {
      if(data_len > FIELD_MAX) {
        return 0;
      }
      set_string(args, data, data_len);
    } else if(!strcmp(name, "env")) {
      if(data_len > FIELD_MAX) {
        return 0;
      }
      set_string(env, data, data_len);
    } else if(!strcmp(name, "cwd")) {
      if(data_len > CWD_MAX) {
        return 0;
      }
      set_string(cwd, data, data_len);
    } else if(!strcmp(name, "pipe")) {
      *pipe = data_len > 0 && data[0] == '1';
    } else if(!strcmp(name, "elf")) {
      *elf = data;
      *elf_len = data_len;
    }

    ptr = next+2;
  }

  return *elf && *elf_len;
}


static void
stream_pipe(int fd, int pipefd) {
  static const char head[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/x-log; charset=utf-8\r\n"
    "Cache-Control: no-cache\r\n"
    "Transfer-Encoding: chunked\r\n"
    "Access-Control-Allow-Origin: *\r\n"
    "Connection: close\r\n"
    "\r\n";
  char buf[4096];

  if(!send_all(fd, head, sizeof(head)-1)) {
    for(;;) {
      struct pollfd pfd = {.fd = pipefd, .events = POLLIN};
      int ready = poll(&pfd, 1, IO_TIMEOUT_S*1000);
      ssize_t n;
      char chunk[32];
      int chunk_len;

      if(ready < 0) {
        if(errno == EINTR) {
          continue;
        }
        break;
      }
      if(ready == 0) {
        break;
      }
      n = read(pipefd, buf, sizeof(buf));

      if(n < 0) {
        if(errno == EINTR) {
          continue;
        }
        break;
      }
      if(n == 0) {
        break;
      }

      chunk_len = snprintf(chunk, sizeof(chunk), "%zx\r\n", (size_t)n);
      if(send_all(fd, chunk, (size_t)chunk_len) ||
         send_all(fd, buf, (size_t)n) ||
         send_all(fd, "\r\n", 2)) {
        break;
      }
    }

    send_all(fd, "0\r\n\r\n", 5);
  }

  close(pipefd);
}


static int
elfldr_request(int fd, request_t* req) {
  char boundary[BOUNDARY_MAX+1];
  char* args = 0;
  char* env = 0;
  char* cwd = 0;
  const char* elf = 0;
  size_t elf_len = 0;
  int pipe = 0;
  int launched;

  if(get_boundary(req->content_type, boundary, sizeof(boundary))) {
    return respond(fd, 400, "text/plain", "", 0);
  }
  if(!multipart_fields(req, boundary, &args, &env, &cwd, &pipe,
                       &elf, &elf_len)) {
    free(args);
    free(env);
    free(cwd);
    return respond(fd, 400, "text/plain", "", 0);
  }

  launched = sys_launch_payload(cwd ? cwd : "/", (uint8_t*)elf, elf_len,
                                args, env);
  free(args);
  free(env);
  free(cwd);

  if(launched < 0) {
    return respond(fd, 503, "text/plain", "", 0);
  }

  if(pipe) {
    stream_pipe(fd, launched);
    return 0;
  }

  close(launched);
  return respond(fd, 200, "text/plain", "", 0);
}


static void
handle_connection(int fd) {
  char* header;
  request_t req;
  int status;

  if(!(header=malloc(HEADER_MAX+1))) {
    respond(fd, 500, "text/plain", "", 0);
    return;
  }

  status = read_request(fd, &req, header);
  if(status != 200) {
    respond(fd, (unsigned int)status, "text/plain", "", 0);
    free(req.body);
    free(header);
    return;
  }

  if(!strcmp(req.method, "GET") && !strcmp(req.path, "/version")) {
    respond(fd, 200, "application/json", PAGE_VERSION, strlen(PAGE_VERSION));
  } else if(!strcmp(req.method, "POST") && !strcmp(req.path, "/elfldr")) {
    elfldr_request(fd, &req);
  } else {
    respond(fd, 404, "text/plain", "", 0);
  }

  free(req.body);
  free(header);
}


/*
 * One connection at a time used to be enough, but a single client that keeps a
 * connection open (a preconnect, a spawn that is still running) then blocks
 * every later request, including the launcher's own probes. Serve each
 * connection on its own thread, as the libmicrohttpd build did.
 */
static void*
connection_thread(void* arg) {
  int fd = (int)(intptr_t)arg;

  handle_connection(fd);
  close(fd);

  pthread_mutex_lock(&conn_lock);
  active_connections--;
  pthread_mutex_unlock(&conn_lock);

  return 0;
}


int
websrv_listen(unsigned short port) {
  struct sockaddr_in server_addr;
  int connfd;
  int srvfd;

  if((srvfd=socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    perror("socket");
    return -1;
  }
  fcntl(srvfd, F_SETFD, FD_CLOEXEC);

  if(setsockopt(srvfd, SOL_SOCKET, SO_REUSEADDR, &(int){1},
                sizeof(int)) < 0) {
    perror("setsockopt");
    close(srvfd);
    return -1;
  }

  memset(&server_addr, 0, sizeof(server_addr));
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  server_addr.sin_port = htons(port);

  if(bind(srvfd, (struct sockaddr*)&server_addr, sizeof(server_addr))) {
    perror("bind");
    close(srvfd);
    return -1;
  }

  if(listen(srvfd, 8)) {
    perror("listen");
    close(srvfd);
    return -1;
  }

  while(1) {
    if((connfd=accept(srvfd, NULL, NULL)) < 0) {
      if(errno == EINTR) {
        continue;
      }
      perror("accept");
      break;
    }
    fcntl(connfd, F_SETFD, FD_CLOEXEC);

    pthread_mutex_lock(&conn_lock);
    if(active_connections >= MAX_CONNECTIONS) {
      pthread_mutex_unlock(&conn_lock);
      respond(connfd, 503, "text/plain", "", 0);
      close(connfd);
      continue;
    }
    active_connections++;
    pthread_mutex_unlock(&conn_lock);

    struct timeval timeout = {IO_TIMEOUT_S, 0};
    pthread_t thread;

    setsockopt(connfd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(connfd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    if(pthread_create(&thread, NULL, connection_thread,
                      (void*)(intptr_t)connfd)) {
      perror("pthread_create");
      handle_connection(connfd);
      close(connfd);
      pthread_mutex_lock(&conn_lock);
      active_connections--;
      pthread_mutex_unlock(&conn_lock);
      continue;
    }
    pthread_detach(thread);
  }

  close(srvfd);

  return -1;
}
