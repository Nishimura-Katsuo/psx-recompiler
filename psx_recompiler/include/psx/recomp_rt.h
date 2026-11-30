/* C11 interface between recompiled PlayStation code and its host runtime.
 *
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 Nishimura-Katsuo
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#pragma once

#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct GteState {
  uint32_t data[32];
  uint32_t ctrl[32];
} GteState;

typedef struct PsxCpu {
  uint32_t r[32];
  uint32_t hi, lo;
  uint32_t cop0[32];
  GteState gte;
} PsxCpu;

typedef void (*PsxFn)(PsxCpu* c);

typedef struct PsxModuleInfo {
  const char* name;
  uint32_t base;
  uint32_t size;
  uint32_t sig_addr;
  uint8_t sig[32];
} PsxModuleInfo;

typedef struct PsxFuncInfo {
  int module;
  uint32_t addr;
  PsxFn fn;
  uint32_t check0, check1; /* first two instruction words, to tell apart overlays sharing an address */
} PsxFuncInfo;

extern const PsxModuleInfo psx_modules[];
extern const int psx_module_count;
extern const PsxFuncInfo psx_functions[];
extern const int psx_function_count;

#define R(n) (c->r[n])

/* The host may define these hooks before including the header. */
#ifndef PSX_TRACE
#define PSX_TRACE(addr) ((void)0)
#endif
#ifndef PSX_REPLACED
#define PSX_REPLACED(idx) ((void)0)
#endif
#ifndef PSX_SHADOW
#define PSX_SHADOW(addr, self) ((void)0)
#endif

/* Virtual time. Generated code advances it at loop back-edges and function entries; when it reaches the next
 * scheduled event the runtime runs devices and delivers interrupts. Deterministic: no wall-clock input. */
extern int64_t psx_cycles;
extern int64_t psx_next_event;
void psx_run_events(PsxCpu* c);
#define PSX_TICK(c, n)                                  \
  do {                                                  \
    psx_cycles += (n);                                  \
    if (psx_cycles >= psx_next_event) psx_run_events(c); \
  } while (0)

#define PSX_RAM_SIZE 0x200000u
extern uint8_t* psx_ram;

uint32_t psx_mem_slow_read(uint32_t addr, int size);
void psx_mem_slow_write(uint32_t addr, uint32_t value, int size);

static inline uint32_t psx_ram_offset(uint32_t addr) { return addr & 0x1FFFFFu; }
static inline int psx_is_ram(uint32_t addr) { return (addr & 0x1FFFFFFFu) < 0x00800000u; }

#ifndef PSX_WATCH
#define PSX_WATCH(addr, size, write, value) ((void)0)
#endif

static inline uint8_t mem_r8(uint32_t a) {
  if (psx_is_ram(a)) {
    PSX_WATCH(a, 1, 0, psx_ram[psx_ram_offset(a)]);
    return psx_ram[psx_ram_offset(a)];
  }
  return (uint8_t)psx_mem_slow_read(a, 1);
}
static inline uint16_t mem_r16(uint32_t a) {
  if (psx_is_ram(a) && psx_ram_offset(a) <= PSX_RAM_SIZE - 2u) {
    uint16_t v;
    memcpy(&v, psx_ram + psx_ram_offset(a), 2);
    PSX_WATCH(a, 2, 0, v);
    return v;
  }
  return (uint16_t)psx_mem_slow_read(a, 2);
}
static inline uint32_t mem_r32(uint32_t a) {
  if (psx_is_ram(a) && psx_ram_offset(a) <= PSX_RAM_SIZE - 4u) {
    uint32_t v;
    memcpy(&v, psx_ram + psx_ram_offset(a), 4);
    PSX_WATCH(a, 4, 0, v);
    return v;
  }
  return psx_mem_slow_read(a, 4);
}
static inline void mem_w8(uint32_t a, uint8_t v) {
  if (psx_is_ram(a)) {
    PSX_WATCH(a, 1, 1, v);
    psx_ram[psx_ram_offset(a)] = v;
  } else {
    psx_mem_slow_write(a, v, 1);
  }
}
static inline void mem_w16(uint32_t a, uint16_t v) {
  if (psx_is_ram(a) && psx_ram_offset(a) <= PSX_RAM_SIZE - 2u) {
    PSX_WATCH(a, 2, 1, v);
    memcpy(psx_ram + psx_ram_offset(a), &v, 2);
  } else {
    psx_mem_slow_write(a, v, 2);
  }
}
static inline void mem_w32(uint32_t a, uint32_t v) {
  if (psx_is_ram(a) && psx_ram_offset(a) <= PSX_RAM_SIZE - 4u) {
    PSX_WATCH(a, 4, 1, v);
    memcpy(psx_ram + psx_ram_offset(a), &v, 4);
  } else {
    psx_mem_slow_write(a, v, 4);
  }
}

/* Unaligned word access (little-endian semantics as on the R3000A). */
static inline uint32_t psx_lwl(uint32_t rt, uint32_t addr) {
  uint32_t w = mem_r32(addr & ~3u);
  switch (addr & 3) {
    case 0: return (rt & 0x00FFFFFFu) | (w << 24);
    case 1: return (rt & 0x0000FFFFu) | (w << 16);
    case 2: return (rt & 0x000000FFu) | (w << 8);
    default: return w;
  }
}
static inline uint32_t psx_lwr(uint32_t rt, uint32_t addr) {
  uint32_t w = mem_r32(addr & ~3u);
  switch (addr & 3) {
    case 0: return w;
    case 1: return (rt & 0xFF000000u) | (w >> 8);
    case 2: return (rt & 0xFFFF0000u) | (w >> 16);
    default: return (rt & 0xFFFFFF00u) | (w >> 24);
  }
}
static inline void psx_swl(uint32_t addr, uint32_t rt) {
  uint32_t a = addr & ~3u, w = mem_r32(a);
  switch (addr & 3) {
    case 0: w = (w & 0xFFFFFF00u) | (rt >> 24); break;
    case 1: w = (w & 0xFFFF0000u) | (rt >> 16); break;
    case 2: w = (w & 0xFF000000u) | (rt >> 8); break;
    default: w = rt; break;
  }
  mem_w32(a, w);
}
static inline void psx_swr(uint32_t addr, uint32_t rt) {
  uint32_t a = addr & ~3u, w = mem_r32(a);
  switch (addr & 3) {
    case 0: w = rt; break;
    case 1: w = (w & 0x000000FFu) | (rt << 8); break;
    case 2: w = (w & 0x0000FFFFu) | (rt << 16); break;
    default: w = (w & 0x00FFFFFFu) | (rt << 24); break;
  }
  mem_w32(a, w);
}

static inline void psx_mult(PsxCpu* c, uint32_t a, uint32_t b) {
  int64_t p = (int64_t)(int32_t)a * (int64_t)(int32_t)b;
  c->lo = (uint32_t)p;
  c->hi = (uint32_t)((uint64_t)p >> 32);
}
static inline void psx_multu(PsxCpu* c, uint32_t a, uint32_t b) {
  uint64_t p = (uint64_t)a * (uint64_t)b;
  c->lo = (uint32_t)p;
  c->hi = (uint32_t)(p >> 32);
}
static inline void psx_div(PsxCpu* c, uint32_t a, uint32_t b) {
  int32_t n = (int32_t)a, d = (int32_t)b;
  if (d == 0) {  /* R3000A results for division by zero */
    c->hi = a;
    c->lo = n >= 0 ? 0xFFFFFFFFu : 1u;
  } else if (a == 0x80000000u && d == -1) {
    c->hi = 0;
    c->lo = 0x80000000u;
  } else {
    c->lo = (uint32_t)(n / d);
    c->hi = (uint32_t)(n % d);
  }
}
static inline void psx_divu(PsxCpu* c, uint32_t a, uint32_t b) {
  if (b == 0) {
    c->hi = a;
    c->lo = 0xFFFFFFFFu;
  } else {
    c->lo = a / b;
    c->hi = a % b;
  }
}

/* GTE (COP2), provided by the host. */
uint32_t gte_read_data(GteState* g, int reg);
uint32_t gte_read_ctrl(GteState* g, int reg);
void gte_write_data(GteState* g, int reg, uint32_t v);
void gte_write_ctrl(GteState* g, int reg, uint32_t v);
void gte_command(GteState* g, uint32_t cmd);

/* Control transfer and system services, implemented by the runtime. */
void psx_call(PsxCpu* c, uint32_t addr);
void psx_bios_call(PsxCpu* c, uint32_t table, uint32_t fn);
void psx_syscall(PsxCpu* c, uint32_t pc);
void psx_break(PsxCpu* c, uint32_t pc, uint32_t code);
void psx_invalid(PsxCpu* c, uint32_t pc);
void psx_bad_jump(PsxCpu* c, uint32_t pc, uint32_t target);
void psx_mtc0(PsxCpu* c, int reg, uint32_t v);
void psx_rfe(PsxCpu* c);

#ifdef __cplusplus
}
#endif
