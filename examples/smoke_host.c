#include "recomp_decls.h"

#include <stdio.h>
#include <stdlib.h>

static uint8_t ram[PSX_RAM_SIZE];
uint8_t* psx_ram = ram;
int64_t psx_cycles;
int64_t psx_next_event = INT64_MAX;

void psx_run_events(PsxCpu* cpu) {
  (void)cpu;
  fputs("unexpected event\n", stderr);
  abort();
}

uint32_t psx_mem_slow_read(uint32_t addr, int size) {
  fprintf(stderr, "unexpected read of %d bytes at %08lx\n", size, (unsigned long)addr);
  abort();
}

void psx_mem_slow_write(uint32_t addr, uint32_t value, int size) {
  (void)value;
  fprintf(stderr, "unexpected write of %d bytes at %08lx\n", size, (unsigned long)addr);
  abort();
}

void psx_break(PsxCpu* cpu, uint32_t pc, uint32_t code) {
  (void)cpu;
  fprintf(stderr, "unexpected break %lu at %08lx\n", (unsigned long)code, (unsigned long)pc);
  abort();
}

int main(int argc, char** argv) {
  if (argc != 2 || psx_module_count != 1 || psx_function_count < 1 ||
      psx_functions[0].addr != 0x80010000u) {
    return 1;
  }
  const PsxModuleInfo* module = &psx_modules[psx_functions[0].module];
  const uint32_t offset = psx_ram_offset(module->base);
  if (module->size > PSX_RAM_SIZE - offset) {
    return 2;
  }
  FILE* image = NULL;
#ifdef _MSC_VER
  if (fopen_s(&image, argv[1], "rb") != 0) {
    return 3;
  }
#else
  image = fopen(argv[1], "rb");
  if (!image) {
    return 3;
  }
#endif
  const size_t bytes = fread(ram + offset, 1, module->size, image);
  fclose(image);
  if (bytes != module->size) {
    return 4;
  }

  PsxCpu cpu = {0};
  psx_functions[0].fn(&cpu);
  if (cpu.r[2] != 42 || mem_r32(module->base + 0x100u) != 40 || psx_cycles <= 0) {
    return 5;
  }
  puts("v0 = 42");
  return 0;
}
