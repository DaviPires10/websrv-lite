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

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/event.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>

#include "elfldr.h"
#include "pt.h"


#ifndef IPV6_2292PKTOPTIONS
#define IPV6_2292PKTOPTIONS 25
#endif


#define ELF_MAX_BASE_SIZE (256u << 20)
#define ELF_MAX_ENV_SIZE  (1u << 20)


/**
 * Convenient macros.
 **/
#define ROUND_PG(x) (((x) + (PAGE_SIZE - 1)) & ~(PAGE_SIZE - 1))
#define TRUNC_PG(x) ((x) & ~(PAGE_SIZE - 1))
#define PFLAGS(x)   ((((x) & PF_R) ? PROT_READ  : 0) | \
		     (((x) & PF_W) ? PROT_WRITE : 0) | \
		     (((x) & PF_X) ? PROT_EXEC  : 0))


/**
 * Context structure for the ELF loader.
 **/
typedef struct elfldr_ctx {
  uint8_t* elf;
  pid_t    pid;

  intptr_t base_addr;
  size_t   base_size;
  void*    base_mirror;
} elfldr_ctx_t;


/**
 * Absolute path to the SceSpZeroConf eboot.
 **/
static const char* SceSpZeroConf = "/system/vsh/app/NPXS40112/eboot.bin";


static int
range_in(size_t size, uint64_t offset, uint64_t length) {
  return offset <= size && length <= size - offset;
}


/**
* Parse a R_X86_64_RELATIVE relocatable.
**/
static int
r_relative(elfldr_ctx_t *ctx, Elf64_Rela* rela) {
  intptr_t* loc;
  intptr_t val;

  if(!range_in(ctx->base_size, rela->r_offset, sizeof(*loc))) {
    return -1;
  }

  loc = ctx->base_mirror + rela->r_offset;
  val = ctx->base_addr + rela->r_addend;

  *loc = val;

  return 0;
}


/**
 * Load an ELF into the address space of a process with the given pid.
 **/
static intptr_t
elfldr_load(pid_t pid, uint8_t *elf, size_t elf_size) {
  Elf64_Ehdr *ehdr;
  Elf64_Phdr *phdr;
  Elf64_Shdr *shdr = 0;

  elfldr_ctx_t ctx = {.elf = elf, .pid=pid};

  size_t min_vaddr = -1;
  size_t max_vaddr = 0;
  size_t load_count = 0;
  int error = 0;

  // Sanity check, we only support 64bit ELFs.
  if(elf_size < sizeof(Elf64_Ehdr) ||
     elf[0] != 0x7f || elf[1] != 'E' ||
     elf[2] != 'L'  || elf[3] != 'F' ||
     elf[EI_CLASS] != ELFCLASS64) {
    puts("elfldr_load: Malformed ELF file");
    return 0;
  }

  ehdr = (Elf64_Ehdr*)elf;
  if(ehdr->e_phnum == 0 || ehdr->e_phentsize != sizeof(Elf64_Phdr) ||
     !range_in(elf_size, ehdr->e_phoff,
               (uint64_t)ehdr->e_phnum * sizeof(Elf64_Phdr))) {
    puts("elfldr_load: Malformed program headers");
    return 0;
  }

  if(ehdr->e_shnum) {
    if(ehdr->e_shentsize != sizeof(Elf64_Shdr) ||
       !range_in(elf_size, ehdr->e_shoff,
                 (uint64_t)ehdr->e_shnum * sizeof(Elf64_Shdr))) {
      puts("elfldr_load: Malformed section headers");
      return 0;
    }
    shdr = (Elf64_Shdr*)(elf + ehdr->e_shoff);
  }
  phdr = (Elf64_Phdr*)(elf + ehdr->e_phoff);

  // Validate segments and compute size of virtual memory region.
  for(int i=0; i<ehdr->e_phnum; i++) {
    uint64_t end;

    if(phdr[i].p_type != PT_LOAD) {
      continue;
    }

    end = (uint64_t)phdr[i].p_vaddr + phdr[i].p_memsz;
    if(end < phdr[i].p_vaddr ||
       phdr[i].p_filesz > phdr[i].p_memsz ||
       !range_in(elf_size, phdr[i].p_offset, phdr[i].p_filesz)) {
      puts("elfldr_load: Malformed program header");
      return 0;
    }

    if(phdr[i].p_vaddr < min_vaddr) {
      min_vaddr = phdr[i].p_vaddr;
    }
    if(max_vaddr < end) {
      max_vaddr = (size_t)end;
    }
    load_count++;
  }

  if(!load_count || max_vaddr > SIZE_MAX - (PAGE_SIZE - 1)) {
    puts("elfldr_load: No loadable segments");
    return 0;
  }

  min_vaddr = TRUNC_PG(min_vaddr);
  max_vaddr = ROUND_PG(max_vaddr);
  if(max_vaddr <= min_vaddr || min_vaddr != 0) {
    puts("elfldr_load: Unsupported memory layout");
    return 0;
  }
  ctx.base_size = max_vaddr;
  if(ctx.base_size > ELF_MAX_BASE_SIZE) {
    puts("elfldr_load: Image too large");
    return 0;
  }
  if(ehdr->e_entry >= ctx.base_size) {
    puts("elfldr_load: Malformed entry point");
    return 0;
  }

  int flags = MAP_PRIVATE | MAP_ANONYMOUS;
  int prot = PROT_READ | PROT_WRITE;
  if(ehdr->e_type == ET_DYN) {
    ctx.base_addr = 0;
  } else if(ehdr->e_type == ET_EXEC) {
    ctx.base_addr = min_vaddr;
    flags |= MAP_FIXED;
  } else {
    puts("elfldr_load: ELF type not supported");
    return 0;
  }

  if(!(ctx.base_mirror=calloc(1, ctx.base_size))) {
    perror("calloc");
    return 0;
  }

  // Reserve an address space of sufficient size.
  if((ctx.base_addr=pt_mmap(pid, ctx.base_addr, ctx.base_size, prot,
			    flags, -1, 0)) == -1) {
    pt_perror(pid, "pt_mmap");
    free(ctx.base_mirror);
    return 0;
  }

  // Copy segment contents already validated above.
  for(int i=0; i<ehdr->e_phnum; i++) {
    if(phdr[i].p_type == PT_LOAD && phdr[i].p_filesz) {
      memcpy(ctx.base_mirror + phdr[i].p_vaddr,
             ctx.elf + phdr[i].p_offset, phdr[i].p_filesz);
    }
  }

  // Apply relocations.
  for(int i=0; i<ehdr->e_shnum && !error; i++) {
    Elf64_Rela* rela;

    if(shdr[i].sh_type != SHT_RELA) {
      continue;
    }
    if(!range_in(elf_size, shdr[i].sh_offset, shdr[i].sh_size) ||
       shdr[i].sh_size % sizeof(Elf64_Rela)) {
      error = 1;
      break;
    }

    rela = (Elf64_Rela*)(elf + shdr[i].sh_offset);
    for(int j=0; j<shdr[i].sh_size/sizeof(Elf64_Rela) && !error; j++) {
      switch(rela[j].r_info & 0xffffffffl) {
      case R_X86_64_RELATIVE:
	error = r_relative(&ctx, &rela[j]);
	break;
      }
    }
  }

  if(error) {
    free(ctx.base_mirror);
    pt_munmap(pid, ctx.base_addr, ctx.base_size);
    return 0;
  }

  if(pt_copyin(ctx.pid, ctx.base_mirror, ctx.base_addr, ctx.base_size)) {
    perror("pt_copyin");
    free(ctx.base_mirror);
    pt_munmap(pid, ctx.base_addr, ctx.base_size);
    return 0;
  }

  // Set protection bits on mapped segments.
  for(int i=0; i<ehdr->e_phnum && !error; i++) {
    if(phdr[i].p_type != PT_LOAD || phdr[i].p_memsz == 0) {
      continue;
    }
    if(phdr[i].p_vaddr > ctx.base_size ||
       ROUND_PG(phdr[i].p_memsz) > ctx.base_size - phdr[i].p_vaddr) {
      error = 1;
      break;
    }

    if(phdr[i].p_flags & PF_X) {
      if(kernel_mprotect(pid, ctx.base_addr + phdr[i].p_vaddr,
                         ROUND_PG(phdr[i].p_memsz),
                         PFLAGS(phdr[i].p_flags))) {
	perror("kernel_mprotect");
	error = 1;
      }
    } else {
      if(pt_mprotect(pid, ctx.base_addr + phdr[i].p_vaddr,
		     ROUND_PG(phdr[i].p_memsz),
		     PFLAGS(phdr[i].p_flags))) {
	pt_perror(pid, "pt_mprotect");
	error = 1;
      }
    }
  }

  if(!error && pt_msync(pid, ctx.base_addr, ctx.base_size, MS_SYNC)) {
    pt_perror(pid, "pt_msync");
    error = 1;
  }

  free(ctx.base_mirror);

  if(error) {
    pt_munmap(pid, ctx.base_addr, ctx.base_size);
    return 0;
  }

  return ctx.base_addr + ehdr->e_entry;
}


/**
 * Create payload args in the address space of the process with the given pid.
 **/
static intptr_t
elfldr_payload_args(pid_t pid) {
  int master_opts[6] = {20, IPPROTO_IPV6, IPV6_TCLASS, 0, 0, 0};
  int victim_opts[5] = {0};
  intptr_t args_data[6];
  int pipefds[2];
  int sockfds[2];
  int zero = 0;
  int victim_sock;
  int master_sock;
  intptr_t buf;
  intptr_t args;
  intptr_t rwpipe;
  intptr_t rwpair;
  intptr_t kpipe_addr;
  intptr_t payloadout;
  intptr_t getpid;
  int pipe0;
  int pipe1;

  if((buf=pt_mmap(pid, 0, PAGE_SIZE, PROT_READ | PROT_WRITE,
		  MAP_ANONYMOUS | MAP_PRIVATE, -1, 0)) == -1) {
    pt_perror(pid, "pt_mmap");
    return 0;
  }

  if((master_sock=pt_socket(pid, AF_INET6, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
    pt_perror(pid, "pt_socket");
    return 0;
  }

  if(pt_copyin(pid, master_opts, buf, sizeof(master_opts)) ||
     pt_setsockopt(pid, master_sock, IPPROTO_IPV6, IPV6_2292PKTOPTIONS,
                   buf, sizeof(master_opts))) {
    pt_perror(pid, "pt_setsockopt");
    return 0;
  }

  if((victim_sock=pt_socket(pid, AF_INET6, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
    pt_perror(pid, "pt_socket");
    return 0;
  }

  if(pt_copyin(pid, victim_opts, buf, sizeof(victim_opts)) ||
     pt_setsockopt(pid, victim_sock, IPPROTO_IPV6, IPV6_PKTINFO,
                   buf, sizeof(victim_opts))) {
    pt_perror(pid, "pt_setsockopt");
    return 0;
  }

  if(kernel_overlap_sockets(pid, master_sock, victim_sock)) {
    puts("kernel_overlap_sockets failed");
    return 0;
  }

  if(pt_pipe(pid, buf)) {
    pt_perror(pid, "pt_pipe");
    return 0;
  }
  if((pipe0=pt_getint(pid, buf)) < 0 || (pipe1=pt_getint(pid, buf+4)) < 0) {
    puts("pt_getint failed");
    return 0;
  }

  args       = buf;
  rwpipe     = buf + 0x100;
  rwpair     = buf + 0x200;
  kpipe_addr = kernel_get_proc_file(pid, pipe0);
  payloadout = buf + 0x300;
  getpid     = pt_resolve(pid, "HoLVWNanBBc");

  if(!kpipe_addr || !getpid) {
    puts("elfldr_payload_args: resolve failed");
    return 0;
  }

  args_data[0] = getpid;
  args_data[1] = rwpipe;
  args_data[2] = rwpair;
  args_data[3] = kpipe_addr;
  args_data[4] = KERNEL_ADDRESS_DATA_BASE;
  args_data[5] = payloadout;
  pipefds[0] = pipe0;
  pipefds[1] = pipe1;
  sockfds[0] = master_sock;
  sockfds[1] = victim_sock;

  if(pt_copyin(pid, args_data, args, sizeof(args_data)) ||
     pt_copyin(pid, pipefds, rwpipe, sizeof(pipefds)) ||
     pt_copyin(pid, sockfds, rwpair, sizeof(sockfds)) ||
     pt_copyin(pid, &zero, payloadout, sizeof(zero))) {
    pt_perror(pid, "pt_copyin");
    return 0;
  }

  return args;
}


static int
elfldr_raise_privileges(pid_t pid) {
  static const uint8_t caps[16] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
				   0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff};
  intptr_t vnode;

  if(!(vnode=kernel_get_root_vnode())) {
    return -1;
  }
  if(kernel_set_proc_rootdir(pid, vnode)) {
    return -1;
  }
  if(kernel_set_proc_jaildir(pid, 0)) {
    return -1;
  }
  if(kernel_set_ucred_uid(pid, 0)) {
    return -1;
  }
  if(kernel_set_ucred_caps(pid, caps)) {
    return -1;
  }

  return 0;
}


/**
 * Prepare registers of a process for execution of an ELF.
 **/
static int
elfldr_prepare_exec(pid_t pid, uint8_t *elf, size_t elf_size) {
  intptr_t entry;
  intptr_t args;
  struct reg r;

  if(pt_getregs(pid, &r)) {
    perror("pt_getregs");
    return -1;
  }

  if(!(entry=elfldr_load(pid, elf, elf_size))) {
    puts("elfldr_load failed");
    return -1;
  }

  if(!(args=elfldr_payload_args(pid))) {
    puts("elfldr_payload_args failed");
    return -1;
  }

  if(pt_setlong(pid, r.r_rsp-8, r.r_rip)) {
    perror("pt_setlong");
    return -1;
  }
  r.r_rsp -= 8;
  r.r_rip = entry;
  r.r_rdi = args;

  if(pt_setregs(pid, &r)) {
    perror("pt_setregs");
    return -1;
  }

  return 0;
}


static int
elfldr_set_heap_size(pid_t pid) {
  intptr_t sceLibcHeapSize;
  intptr_t sceLibcParam;
  intptr_t sceProcParam;
  intptr_t Need_sceLibc;
  intptr_t faddr;

  if(!(faddr=pt_resolve(pid, "959qrazPIrg"))) {
    puts("pt_resolve failed");
    return -1;
  }
  if(!(sceProcParam=pt_call(pid, faddr, 0, 0, 0, 0, 0, 0))) {
    pt_perror(pid, "pt_sceKernelGetProcParam");
    return -1;
  }

  if(pt_copyout(pid, sceProcParam+56, &sceLibcParam,
		  sizeof(sceLibcParam))) {
    perror("pt_copyout");
    return -1;
  }

  if(pt_copyout(pid, sceLibcParam+16, &sceLibcHeapSize,
		  sizeof(sceLibcHeapSize))) {
    perror("pt_copyout");
    return -1;
  }

  if(pt_setlong(pid, sceLibcHeapSize, -1)) {
    perror("pt_setlong");
    return -1;
  }

  if(pt_copyout(pid, sceLibcParam+72, &Need_sceLibc,
		  sizeof(Need_sceLibc))) {
    perror("pt_copyout");
    return -1;
  }

  return pt_setlong(pid, sceLibcParam+32, Need_sceLibc);
}


static int
elfldr_call_with_string(pid_t pid, const char* str, int sysno, intptr_t pre) {
  intptr_t buf;
  size_t len;
  long ret;
  int err = 0;

  len = strlen(str) + 1;
  if(len > PAGE_SIZE) {
    puts("elfldr_call_with_string: value too long");
    return -1;
  }

  if((buf=pt_mmap(pid, 0, PAGE_SIZE, PROT_READ | PROT_WRITE,
		  MAP_ANONYMOUS | MAP_PRIVATE, -1, 0)) == -1) {
    pt_perror(pid, "pt_mmap");
    return -1;
  }

  if(pt_copyin(pid, str, buf, len)) {
    puts("pt_copyin() failed");
    err = -1;
  } else {
    if(sysno == SYS_chdir) {
      ret = pt_syscall(pid, sysno, buf, 0, 0, 0, 0, 0);
    } else {
      ret = pt_syscall(pid, sysno, pre, buf, 0, 0, 0, 0);
    }
    if(ret < 0) {
      pt_perror(pid, sysno == SYS_chdir ? "chdir" : "thr_set_name");
      err = -1;
    }
  }

  if(pt_msync(pid, buf, PAGE_SIZE, MS_SYNC)) {
    puts("pt_msync() failed");
    err = -1;
  }
  if(pt_munmap(pid, buf, PAGE_SIZE)) {
    puts("pt_munmap() failed");
    err = -1;
  }

  return err;
}


static int
elfldr_set_procname(pid_t pid, const char* name) {
  char procname[32]; /* SYS_thr_set_name accepts at most 31 bytes */
  size_t len;

  if(!name || !*name) {
    name = "payload";
  }
  len = strlen(name);
  if(len >= sizeof(procname)) {
    len = sizeof(procname) - 1;
  }
  memcpy(procname, name, len);
  procname[len] = 0;

  return elfldr_call_with_string(pid, procname, SYS_thr_set_name, -1);
}


static int
elfldr_set_environ(pid_t pid, char** envp) {
  size_t size = sizeof(char*);
  intptr_t environ_addr = 0;
  intptr_t envp_addr = 0;
  intptr_t pos = 0;
  int n = 0;

  // no env variables defined
  if(!envp || !envp[0]) {
    return 0;
  }

  // compute needed memory size and number of variables
  while(envp[n]) {
    size_t len;
    if(n >= 255) {
      puts("elfldr_set_environ: too many variables");
      return -1;
    }
    len = strlen(envp[n]) + 1;
    if(size > ELF_MAX_ENV_SIZE - 8 ||
       len > ELF_MAX_ENV_SIZE - 8 - size) {
      puts("elfldr_set_environ: environment too large");
      return -1;
    }
    size += 8 + len;
    n++;
  }
  size = ROUND_PG(size);

  // allocate memory
  if((envp_addr=pt_mmap(pid, 0, size, PROT_WRITE | PROT_READ,
			MAP_ANONYMOUS | MAP_PRIVATE,
			-1, 0)) == -1) {
    pt_perror(pid, "pt_mmap");
    return -1;
  }

  // copy data
  pos = envp_addr + ((n + 1) * 8);
  for(int i=0; i<n; i++) {
    size_t len = strlen(envp[i]) + 1;

    // copy string
    if(pt_copyin(pid, envp[i], pos, len)) {
      perror("pt_copyin");
      goto fail;
    }

    // copy pointer to string 
    if(pt_setlong(pid, envp_addr + (i*8), pos)) {
      perror("pt_setlong");
      goto fail;
    }
    pos += len;
  }

  // null-terminate envp_addr
  if(pt_setlong(pid, envp_addr + (n*8), 0)) {
    perror("pt_setlong");
    goto fail;
  }

  // resolve "environ"
  if(!(environ_addr=pt_resolve(pid, "+2thxYZ4syk"))) {
    perror("pt_resolve");
    goto fail;
  }

  if(pt_setlong(pid, environ_addr, envp_addr)) {
    perror("pt_setlong");
    goto fail;
  }

  return 0;

fail:
  pt_munmap(pid, envp_addr, size);
  return -1;
}


static int
elfldr_set_stdio(pid_t pid, int stdio) {
  int err = 0;

  if(stdio >= 0) {
    if((stdio=pt_rdup(pid, getpid(), stdio)) < 0) {
      pt_perror(pid, "pt_rdup");
      err = -1;
    }
    else if(pt_dup2(pid, stdio, STDOUT_FILENO) < 0) {
      pt_perror(pid, "pt_dup2");
      err = -1;
    }
    else if(pt_dup2(pid, stdio, STDERR_FILENO) < 0) {
      pt_perror(pid, "pt_dup2");
      err = -1;
    }
    else if (pt_close(pid, stdio) < 0) {
      pt_perror(pid, "pt_close");
      err = -1;
    }
  }

  return err;
}


static int
elfldr_exec(pid_t pid, uint8_t* elf, size_t elf_size) {
  uint8_t privcaps[16] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                          0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff};
  uint8_t orgcaps[16];

  if(kernel_get_ucred_caps(pid, orgcaps)) {
    puts("kernel_get_ucred_caps failed");
    return -1;
  }
  if(kernel_set_ucred_caps(pid, privcaps)) {
    puts("kernel_set_ucred_caps failed");
    return -1;
  }

  if(elfldr_prepare_exec(pid, elf, elf_size)) {
    puts("elfldr_prepare_exec failed");
    kernel_set_ucred_caps(pid, orgcaps);
    return -1;
  }

  if(kernel_set_ucred_caps(pid, orgcaps)) {
    puts("kernel_set_ucred_caps failed");
    return -1;
  }

  if(pt_detach(pid, SIGCONT)) {
    perror("pt_detach");
    return -1;
  }

  return 0;
}



static int
sys_budget_set(long budget) {
  return __syscall(0x23b, budget);
}


static int
elfldr_rfork_entry(void* ctx) {
  char** argv = (char**)ctx;

  if(sys_budget_set(0)) {
    klog_perror("sys_budget_set");
    return -1;
  }
  if(open("/dev/deci_stdin", O_RDONLY) < 0) {
    klog_perror("open");
    return -1;
  }
  if(open("/dev/deci_stdout", O_WRONLY) < 0) {
    klog_perror("open");
    return -1;
  }
  if(open("/dev/deci_stderr", O_WRONLY) < 0) {
    klog_perror("open");
    return -1;
  }

  if(ptrace(PT_TRACE_ME, 0, 0, 0)) {
    klog_perror("ptrace");
    return -1;
  }

  execve(SceSpZeroConf, argv, 0);
  klog_perror("execve");
  return -1;
}


static int
elfldr_abort(pid_t pid) {
  if(pt_detach(pid, SIGKILL)) {
    kill(pid, SIGKILL);
  }
  return -1;
}


static void
elfldr_reap(pid_t pid) {
  int status;

  while(waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
}


/**
 * Execute an ELF inside a new process.
 **/
pid_t
elfldr_spawn(const char* cwd, int stdio, uint8_t* elf, size_t elf_size,
             char** argv, char** envp) {
  uint8_t int3instr = 0xcc;
  struct kevent evt;
  intptr_t brkpoint;
  uint8_t orginstr;
  void *stack;
  pid_t pid;
  int kq;

  if((kq=kqueue()) < 0) {
    perror("kqueue");
    return -1;
  }

  if(!(stack=malloc(PAGE_SIZE))) {
    perror("malloc");
    close(kq);
    return -1;
  }

  if((pid=rfork_thread(RFPROC | RFCFDG | RFMEM, stack+PAGE_SIZE-8,
		       elfldr_rfork_entry, (void*)argv)) < 0) {
    perror("rfork_thread");
    free(stack);
    close(kq);
    return -1;
  }

  EV_SET(&evt, pid, EVFILT_PROC, EV_ADD, NOTE_EXEC, 0, 0);
  if(kevent(kq, &evt, 1, &evt, 1, 0) < 0) {
    perror("kevent");
    kill(pid, SIGKILL);
    elfldr_reap(pid);
    free(stack);
    close(kq);
    return -1;
  }

  if(pt_wait(pid)) {
    perror("waitpid");
    kill(pid, SIGKILL);
    elfldr_reap(pid);
    free(stack);
    close(kq);
    return -1;
  }

  free(stack);
  close(kq);

  if(elfldr_raise_privileges(pid)) {
    puts("elfldr_raise_privileges failed");
    return elfldr_abort(pid);
  }

  // The proc is now in the STOP state, with the instruction pointer pointing
  // at the libkernel entry. Let the kernel assign process parameters accessed
  // via sceKernelGetProcParam()
  if(pt_syscall(pid, 599, 0, 0, 0, 0, 0, 0)) {
    puts("sys_dynlib_process_needed_and_relocate failed");
    return elfldr_abort(pid);
  }

  // Allow libc to allocate arbitrary amount of memory.
  if(elfldr_set_heap_size(pid)) {
    puts("elfldr_set_heap_size failed");
    return elfldr_abort(pid);
  }

  //Insert a breakpoint at the eboot entry.
  if(!(brkpoint=kernel_dynlib_entry_addr(pid, 0))) {
    puts("kernel_dynlib_entry_addr failed");
    return elfldr_abort(pid);
  }
  brkpoint += 58;// offset to invocation of main()

  if(kernel_mprotect(pid, brkpoint, PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC)) {
    puts("kernel_mprotect failed");
    return elfldr_abort(pid);
  }

  if(pt_copyout(pid, brkpoint, &orginstr, sizeof(orginstr))) {
    perror("pt_copyout");
    return elfldr_abort(pid);
  }
  if(pt_copyin(pid, &int3instr, brkpoint, sizeof(int3instr))) {
    perror("pt_copyin");
    return elfldr_abort(pid);
  }

  // Continue execution until we hit the breakpoint, then remove it.
  if(pt_continue(pid, SIGCONT)) {
    perror("pt_continue");
    return elfldr_abort(pid);
  }
  if(pt_wait(pid)) {
    perror("waitpid");
    return elfldr_abort(pid);
  }
  if(pt_copyin(pid, &orginstr, brkpoint, sizeof(orginstr))) {
    perror("pt_copyin");
    return elfldr_abort(pid);
  }

  if(elfldr_set_procname(pid, argv ? argv[0] : 0)) {
    puts("elfldr_set_procname failed");
    return elfldr_abort(pid);
  }
  if(elfldr_set_environ(pid, envp)) {
    puts("elfldr_set_environ failed");
    return elfldr_abort(pid);
  }
  if(elfldr_call_with_string(pid, cwd ? cwd : "/", SYS_chdir, 0)) {
    puts("elfldr_set_cwd failed");
    return elfldr_abort(pid);
  }
  if(elfldr_set_stdio(pid, stdio)) {
    puts("elfldr_set_stdio failed");
    return elfldr_abort(pid);
  }

  // Execute the ELF
  if(elfldr_exec(pid, elf, elf_size)) {
    return elfldr_abort(pid);
  }

  return pid;
}

