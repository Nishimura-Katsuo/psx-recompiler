# PSX Recompiler

Translate PlayStation MIPS R3000A code into C11. The recompiler discovers functions and control flow from executable images and emits C, dispatch tables, and load metadata. It runs on Python 3.11 or newer with the standard library.

**Work in progress.** The standalone recompiler has been verified with synthetic PS-X executables on Windows and Linux. Compatibility with arbitrary PS1 binaries, including retail games, remains unverified.

## Quick start

From a checkout, run either command with an executable or disc you supply.

~~~sh
python -m psx_recompiler --exe path/to/PROGRAM.EXE --out out/program
python -m psx_recompiler --disc path/to/disc.cue --out out/disc
~~~

The output path must be new or empty. The tool publishes the generated files as a set after generation succeeds. Use a fresh path for each run.

To install the command on your PATH, run `python -m pip install .`. The installed command is `psx-recompiler`.

## Run a synthetic program

From the checkout root, use Python and Clang to create a small PS-X EXE, generate C, then compile and run it. On Linux you can substitute GCC for Clang. The program prints `v0 = 42`.

~~~sh
python examples/make_smoke_exe.py out/smoke.exe
python -m psx_recompiler --exe out/smoke.exe --out out/generated
clang -std=c11 -Iout/generated examples/smoke_host.c out/generated/recomp_main_000.c out/generated/recomp_table.c -o out/smoke-host.exe
./out/smoke-host.exe out/generated/modules/main.bin
~~~

The example host loads the generated module image into RAM and calls the translated entry point through the dispatch table. The fixture checks a RAM write, a load delay, and branch and return delay slots.

## Disc images and profiles

`--disc` reads ISO9660 data from cooked 2048-byte sectors or raw 2352-byte Mode 1 or Mode 2 Form 1 sectors. With a CUE sheet it uses binary data track 01 and its `INDEX 01`. CHD, subchannel data, further sessions, and multi-extent or interleaved files are outside the supported input formats.

By default it reads the boot path from `SYSTEM.CNF`, falling back to `PSX.EXE` when `SYSTEM.CNF` is absent. An optional TOML profile lets you specify files and overlays explicitly and supply analysis hints.

~~~toml
[[executables]]
name = "main"
file = "PROGRAM.EXE"
hosts_overlays = true

[[overlays]]
name = "level"
file = "DATA/LEVEL.EXE"

[seeds]
main = [0x80010100]

[drop]
main = ["80010300"]

[hle.level]
"80030200" = "host_level_function"
~~~

Pass it as `--config profile.toml`. A module name must start with an ASCII letter and contain only letters, digits, and underscores. Paths are case insensitive within the disc. Each executable or overlay must carry a PS-X EXE header. The reader also handles the Exact LZ variant of compressed PEX.

See the [PlayStation file format reference](https://psx-spx.consoledev.net/cdromfileformats/) for the PS-X EXE header and `SYSTEM.CNF` format.

- `hosts_overlays` enables cross-module call discovery between that executable and its overlays.
- `seeds` supplies known entry points. `drop` suppresses heuristic candidates while keeping entry points reached by explicit seeds or direct control flow.
- `hle` maps guest function entry points to host implementations with the signature `void name(PsxCpu* cpu)`. Use a project-specific prefix to avoid collisions with generated functions, the C standard library, and the runtime ABI.

With `--exe`, the module name is `main`, and the profile can supply seeds, drops, or host implementations for it.

## Generated files and host integration

- `recomp_*.c` and `recomp_decls.h` contain translated functions and declarations. Compile the C files listed in `recomp_files.cmake`, which sets `PSX_RECOMP_SOURCES`.
- `recomp_table.c` exports `psx_modules` and `psx_functions`. Function entries carry the guest address, host function pointer, and first two guest instruction words. Module entries carry load ranges and residency signatures for overlay dispatch.
- `modules/` contains the extracted load images and discovered addresses. `manifest.json` records entry PC, load address, initial GP and stack, BSS, discovery counts, and warnings per generation. Addresses are hexadecimal strings. A null stack value means the header leaves the stack unchanged.
- `psx/recomp_rt.h` defines the C ABI. Add the output directory to the include path and link the host services used by the emitted code. [The smoke host](examples/smoke_host.c) shows the minimum for this fixture.

A general-purpose host must load modules, initialize registers and BSS, and supply memory-mapped I/O, CPU events, COP0, GTE, BIOS, and indirect dispatch as used by its input. When resolving a call by guest address, use the loaded module and verify its residency where overlays share addresses. Missing targets may need an interpreter fallback. The example handles only its synthetic program.

The current C helpers assume a little-endian host. Function discovery and overlay residency use heuristics. Review the manifest for unresolved control flow, invalid instructions, and unsupported load-delay cases. Timing ticks are estimates. Full CPU exception semantics and cycle accuracy remain unverified.

## Development

Run `python -m unittest discover -s tests -v` from the checkout root. Tests build their own inputs and need a C11 compiler for native execution. The default is `clang` on Windows and `cc` elsewhere. Set `CC` to choose a compatible compiler executable.

Keep disc images, BIOS files, extracted modules, and translated game code in local directories such as `local/` or `out/`.

## License

The recompiler and its C interface are available under the [MIT License](LICENSE).
