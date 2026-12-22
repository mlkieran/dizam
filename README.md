# dizam

A single-header x86 / x86-64 disassembler for C and C++. No C runtime, no
allocation, no `#include`. It covers every instruction in Intel's own database,
AVX-512, AVX10 and APX included, and never reads past the buffer you give it.

| | |
|---|---|
| Speed, one core | 7.5 ns to find a length, 11 ns to identify an instruction, 18 ns to decode it fully |
| Size | 4 KB for lengths only, 98 KB with everything |
| Memory | No heap, no writable globals, at most 256 bytes of stack per function |

## Use it in your project

You need one file, [`dizam.h`](dizam.h). There is nothing to build or link.

1. [Download `dizam.h`](https://raw.githubusercontent.com/mlkieran/dizam/main/dizam.h)
   and put it next to your source:

   ```
   curl -LO https://raw.githubusercontent.com/mlkieran/dizam/main/dizam.h
   ```

2. In one `.c` or `.cpp` file, define `DZ_IMPLEMENTATION` before including it.
   In any other file, include it without the define.

3. Compile as usual. This is a complete program:

```c
#include <stdio.h>

#define DZ_IMPLEMENTATION
#include "dizam.h"

int main(void)
{
	static const unsigned char code[] = {
		0x48, 0x8b, 0x44, 0x24, 0x08,   /* mov rax, [rsp+0x8] */
		0x48, 0x85, 0xc0,               /* test rax, rax */
		0xc3                            /* ret */
	};
	struct dz_insn insn;
	char txt[DZ_FMT_MAX];
	dz_usize off = 0;

	while (off < sizeof(code)) {
		int n = dz_decode(&insn, code + off, sizeof(code) - off, DZ_64);

		if (n < 0)
			return 1;
		dz_format(txt, sizeof(txt), &insn, 0x1000 + off, DZ_FMT_INTEL);
		printf("%s\n", txt);
		off += n;
	}
	return 0;
}
```

```
$ gcc main.c -o main && ./main
mov rax, [rsp+0x8]
test rax, rax
ret
```

Only need instruction lengths, for hooking? Add `#define DZ_LEN_ONLY` above
`DZ_IMPLEMENTATION` and call `dz_len()`.

**Forking.** Fork it and include `dizam.h` from your fork, or add the repository
as a submodule. The rest of the repository is only for changing dizam itself:

| Path | What it is |
|---|---|
| `dizam.h` | The library |
| `dz_smoke.c` | A one-file test to run on your compiler |
| `tools/` | Generates the tables inside `dizam.h` and checks the source |
| `tests/` | The full test suite |
| `PLAN.md` | Design notes and measurements |

It is MIT licensed. The tables come from Intel XED (Apache-2.0). Both licence
texts are at the end of `dizam.h`, so keep them there when you copy it.

**Status.** The decoder and the text output are complete and tested. Before you
rely on it, know that:

- It has been built and tested with clang, gcc and clang-cl. It has not been
  built with Microsoft's own compiler, in a Windows driver or in a Linux kernel
  module, and big-endian builds compile but have never been run.
- `DZ_F_STRICT`, `DZ_F_KNC`, `DZ_NO_VEX`, `DZ_NO_EVEX`, `DZ_NO_AMD` and most
  `DZ_CFG_*` macros do nothing yet. Section 13 says which.
- It can only disassemble. The header declares an encoder that is not written.
- The API may still change before the first release.

[PLAN.md](PLAN.md) has the design, the measurements and the open work.

## Contents

1. [What it does](#1-what-it-does)
2. [Quick start](#2-quick-start)
3. [Adding it to a project](#3-adding-it-to-a-project)
4. [Modes, flags and return codes](#4-modes-flags-and-return-codes)
5. [Decoding](#5-decoding)
6. [Operands and instruction detail](#6-operands-and-instruction-detail)
7. [Formatting text](#7-formatting-text)
8. [Mnemonic ids](#8-mnemonic-ids)
9. [Not written yet: encoding](#9-not-written-yet-encoding)
10. [Memory use](#10-memory-use)
11. [AVX-512 and APX](#11-avx-512-and-apx)
12. [Freestanding use](#12-freestanding-use)
13. [Configuration macros](#13-configuration-macros)
14. [Instruction coverage](#14-instruction-coverage)
15. [The smoketest](#15-the-smoketest)
16. [Size and speed](#16-size-and-speed)
17. [Coming from HDE32 / HDE64](#17-coming-from-hde32--hde64)
18. [Gotchas](#18-gotchas)
19. [Licence](#19-licence)

---

## 1. What it does

| | |
|---|---|
| **Length** | `dz_len()` returns the length of the instruction at a pointer. It has no output structure and writes nothing to caller memory. |
| **Decode** | `dz_decode()` fills a 48-byte `struct dz_insn`: prefixes, opcode, ModRM/SIB, displacement, immediate, register numbers, operand/address size, mnemonic id. |
| **Identify** | `dz_id()` says which instruction it is in little more than half the time of `dz_decode()`. `dz_fill()` completes the result when you want the rest. |
| **Detail** | `dz_ops()` gives typed operands. `dz_detail()` gives registers read and written, flag effects, ISA set, privilege level. `dz_target()` gives branch targets and RIP-relative addresses. |
| **Format** | `dz_format()` writes NASM-compatible Intel syntax into a caller buffer. |

Design constraints:

- **One file.** `dizam.h`, stb style.
- **Freestanding.** No libc call and no compiler helper call (`memset`, `memcpy`,
  `__chkstk`, `_alldiv`, `_fltused`, the `/GS` cookie). Meant for kernel
  drivers, UEFI, bare metal and position-independent blobs.
- **Complete.** Every instruction in Intel XED `v2026.11.29`: legacy, x87, MMX,
  SSE through SSE4.2, VEX (AVX, AVX2, FMA, BMI), EVEX (all AVX-512, AVX10.1,
  AVX10.2), APX (REX2, extended EVEX, NDD, NF, CCMP, PUSH2), AMX, CET, VMX,
  SGX, TDX. AMD-only instructions (XOP, 3DNow!, SSE4a, FMA4, TBM, SVM) are
  included. "Every" means every pattern line of that
  XED tag: the generator's coverage ledger maps each one to a table row or to
  a listed reason (compiled out by default, withdrawn). Nothing is dropped
  silently. This includes families not named here, such as TSX, Key Locker,
  SMX, FRED, UINTR and AMD LWP.
- **16-, 32- and 64-bit modes**, chosen per call.
- **No hidden state.** No init function, no globals that change, no allocation.
  Every function is reentrant and safe to call from any number of threads.

## 2. Quick start

**Length of one instruction**

```c
int n = dz_len(ptr, avail, DZ_64);
if (n < 0)
	return n;                 /* DZ_E_TRUNC, DZ_E_INVALID or DZ_E_LONG */
```

**Decode and print**

```c
struct dz_insn insn;
char txt[DZ_FMT_MAX];

if (dz_decode(&insn, ptr, avail, DZ_64) > 0) {
	dz_format(txt, sizeof(txt), &insn, addr, DZ_FMT_INTEL);
	/* txt = "mov rax, [rsp+0x8]" */
}
```

**Find every call in a buffer**

```c
for (off = 0; off < size; off += n) {
	n = dz_id(&insn, code + off, size - off, DZ_64);
	if (n > 0 && insn.mnem == DZ_MN_CALL) {
		dz_fill(&insn);                  /* before dz_target */
		if (insn.flags & DZ_IF_REL)
			seen(dz_target(&insn, addr + off));
	}
	if (n <= 0)
		n = insn.len ? insn.len : 1; /* unknown bytes: step over */
}
```

**Check that it works on your compiler**

```
gcc -O2 -o dz_smoke dz_smoke.c && ./dz_smoke
```

## 3. Adding it to a project

Copy `dizam.h` into the tree. In **exactly one** `.c` or `.cpp` file:

```c
#define DZ_IMPLEMENTATION
#include "dizam.h"
```

Everywhere else, include it without the define. No build flags are required
and nothing needs to be linked.

- The header is a C99 subset that is also valid C++11. Under C++ the
  declarations are wrapped in `extern "C"`.
- `#define DZ_STATIC` before the include makes every function `static`, for use
  inside a single translation unit. Using `DZ_STATIC` in several files gives
  each one its own copy of the tables. `static` does not mean inlined: GCC and
  Clang keep dizam's functions out of line because of the attributes that stop
  runtime-call generation. With `-Wall` it also warns about the functions you
  do not use.
- The header includes nothing. Integer types are derived from compiler
  predefines. `#define DZ_USE_STDINT` takes them from `<stdint.h>` and
  `<stddef.h>` instead.

Types used throughout:

```c
dz_u8  dz_u16  dz_u32  dz_u64      /* unsigned, exact width */
dz_i32 dz_i64                      /* signed                */
dz_usize                           /* pointer-sized unsigned */
```

Naming: public names start with `dz_` or `DZ_`. Anything starting with `dz__`
or `DZ__` is private and may change.

Limits: `DZ_MAX_LEN` (15) is the longest x86 instruction, and a buffer of that
size holds any instruction. `DZ_MAX_OPS` is 5.
`DZ_FMT_MAX` is 192. `DZ_NAME_MAX` is 24.

## 4. Modes, flags and return codes

### Mode word

Every decode call takes a `mode`: one machine mode, optionally OR-ed
with behaviour flags.

| Mode | Meaning |
|---|---|
| `DZ_16` | 16-bit code segment |
| `DZ_32` | 32-bit protected mode |
| `DZ_64` | 64-bit long mode |

| Flag | Effect |
|---|---|
| `DZ_F_AMD` | Model AMD where the vendors differ: `66` before a near branch in 64-bit mode gives a 16-bit displacement, and `0F FF` (UD0) has no ModRM byte (per AMD's manual; not yet cross-checked, see PLAN.md section 13). Default is Intel behaviour. |
| `DZ_F_STRICT` | **No effect yet.** Will reject everything real hardware would fault on (`#UD`): illegal `LOCK`, forbidden prefixes and the like. |
| `DZ_F_LAX` | `dz_decode` returns the length even when no instruction matches, with `mnem = DZ_MN_INVALID`. Useful when only the length matters. |
| `DZ_F_NO_APX` | Treat `D5` (REX2), EVEX map 4 and the EVEX forms of promoted VEX instructions as invalid. The EVEX bits that select `r16`..`r31` are not rejected yet. |
| `DZ_F_MPX` | Decode `0F 1A`/`0F 1B` as MPX `BNDxx` and `F2` as the `BND` prefix. Off by default. |
| `DZ_F_NO_CET` | Decode the CET instructions as the hint NOPs they overlay. |
| `DZ_F_NO_HINTS` | Decode all of `0F 0D` and `0F 18`..`0F 1F` as hint NOPs. |
| `DZ_F_NO_ABM` | `F3 0F B8/BC/BD` are not `POPCNT`/`TZCNT`/`LZCNT`. |
| `DZ_F_DOC_ONLY` | Reject undocumented opcodes and aliases (`82 /r`, `D6`, shift `/6`, `F6 /1`, `F7 /1`). |
| `DZ_F_KNC` | **No effect yet.** Will treat prefix `62` with `U = 0` as Xeon Phi MVEX. |

The validation levels:

| Level | Accepts |
|---|---|
| `DZ_F_LAX` | Anything with a well-formed structure |
| default | Anything that matches a known instruction form |
| `DZ_F_STRICT` | Same as the default for now |

### Return codes

Every `int` function except `dz_mnem_find` returns a negative `DZ_E_*` code on
failure. **Test with
`< 0`, never `<= 0`.** On success:

| Functions | Return |
|---|---|
| `dz_len`, `dz_decode`, `dz_id` | a byte count above zero |
| `dz_mnem_find` | a `DZ_MN_*` id, or `DZ_MN_INVALID` (0) when the name is unknown; never negative |
| `dz_ops` | the instruction's operand count, even when `max_ops` is smaller |
| `dz_format`, `dz_mnem_name`, `dz_reg_name` | the length the full text needs |

The error codes:

| Code | Value | Meaning |
|---|---|---|
| `DZ_E_TRUNC` | -1 | The buffer ended inside the instruction. Supply more bytes. |
| `DZ_E_INVALID` | -2 | Not a valid instruction. `insn->err` says why. |
| `DZ_E_LONG` | -3 | Longer than 15 bytes. |

Codes from -4 down belong to the encoder, which is not written.

`DZ_E_TRUNC` and `DZ_E_INVALID` are different on purpose. A lone `C4` at the
end of a buffer is truncated, not invalid: any result that depends on a byte
beyond `avail` is reported as `DZ_E_TRUNC`.

## 5. Decoding

```c
int dz_len(const void *buf, dz_usize avail, dz_u32 mode);
int dz_decode(struct dz_insn *insn, const void *buf, dz_usize avail, dz_u32 mode);
```

`avail` is the number of readable bytes at `buf`. Neither function reads past
`buf + avail`.

### Choosing `avail`

`avail` must be the number of bytes that are really readable at `buf`. dizam
may load any of them, including bytes after the end of the instruction, so
never pass 15 "to be safe".

- **Buffer of known size:** pass everything that remains (`size - off`). Do not
  clamp it to 15: the fastest paths need 8 (`dz_len`) or 24 (`dz_decode`)
  readable bytes. Shorter windows give the same result through a copy path.
- **Bare pointer** (a function entry, a fault address): pass the bytes left in
  the page, `4096 - (addr & 4095)`. On `DZ_E_TRUNC`, confirm the next page is
  mapped and retry with 4096 more. Or copy up to 15 bytes with a
  fault-tolerant copy and pass the count actually copied.
- **Memory another thread or process can change:** copy it to a local buffer
  first. dizam may read an input byte more than once and assumes it does not
  change during the call.

### `dz_len` and `dz_decode`

**`dz_len`** returns the length, or `DZ_E_TRUNC`, `DZ_E_LONG`, `DZ_E_INVALID`.
It honours the mode and the flags that change instruction structure
(`DZ_F_AMD`, `DZ_F_KNC`, `DZ_F_NO_APX`). It does not check that the bytes form
a *defined* instruction beyond what the length needs.

**`dz_decode`** returns the same length and fills `insn`. The two functions
never disagree:

- If `dz_len` returns `L > 0`, `dz_decode` sets `insn->len = L` and returns `L`
  or `DZ_E_INVALID`.
- If `dz_len` returns an error, `dz_decode` returns the same error.
- On `DZ_E_INVALID` with a known structure, `insn->len` still holds the length,
  so a disassembler can step over the bytes.
- On `DZ_E_TRUNC`, `DZ_E_LONG`, and `DZ_E_INVALID` without a known structure,
  `insn->len` is 0.

`insn` does not need to be initialised. Every byte of it is written on every
path, including error paths.

### `dz_id`: identify now, fill later

```c
int  dz_id(struct dz_insn *insn, const void *buf, dz_usize avail, dz_u32 mode);
void dz_fill(struct dz_insn *insn);
```

`dz_id` does the part of `dz_decode` that says which instruction this is, in a
bit over half the time. It returns what `dz_decode` returns. `dz_fill` then
computes the rest, and the two together give exactly the `struct dz_insn` that
`dz_decode` gives. Use the pair when you scan a lot of code and look closely at
little of it:

```c
n = dz_id(&insn, ptr, avail, DZ_64);
if (n > 0 && insn.mnem == DZ_MN_CALL) {
	dz_fill(&insn);
	callee = dz_target(&insn, addr);
}
```

After `dz_id` these fields are valid: `len`, `opc_off`, `imm_sz`, `enc`, `mnem`,
`form`, `opcode`, `modrm`, `sib`, `ext`, `pfx`, `err`, and in `flags` the bits
`DZ_IF_MODRM`, `DZ_IF_SIB` and `DZ_IF_REL`. The others hold working data until
`dz_fill` has run, and `DZ_IF_PART` is set in `flags` to say so.

**Call `dz_fill` before `dz_ops`, `dz_detail`, `dz_target` or `dz_format`.** They
do not check, and give wrong answers without it. `dz_fill` needs neither the
code bytes nor the mode, and does nothing to a structure that is already
complete.

### Linear disassembly

```c
void dump(const dz_u8 *code, dz_usize size, dz_u64 addr, void (*out)(const char *))
{
	struct dz_insn insn;
	char txt[DZ_FMT_MAX];
	dz_usize off = 0;

	while (off < size) {
		int n = dz_decode(&insn, code + off, size - off, DZ_64);

		if (n == DZ_E_TRUNC || n == DZ_E_LONG)
			break;
		if (n < 0) {                         /* unknown: step over it */
			out("(bad)");
			n = insn.len ? insn.len : 1;
		} else {
			dz_format(txt, sizeof(txt), &insn, addr + off, DZ_FMT_INTEL);
			out(txt);
		}
		off += (dz_usize)n;
	}
}
```

### `struct dz_insn`

48 bytes. All offsets are from the first byte of the instruction.

```c
struct dz_insn {
	dz_u8  len;        /* 1..15; 0 when the length is unknown (see above)   */
	dz_u8  opc_off;    /* offset of the opcode byte                         */
	dz_u8  modrm_off;  /* offset of ModRM       (valid if DZ_IF_MODRM)      */
	dz_u8  disp_off;   /* offset of displacement (valid if disp_sz != 0)    */
	dz_u8  imm_off;    /* offset of immediate    (valid if imm_sz != 0)     */
	dz_u8  disp_sz;    /* 0, 1, 2 or 4                                      */
	dz_u8  imm_sz;     /* total immediate bytes, 0..8                       */
	dz_u8  enc;        /* encoding space << 4 | opcode map                  */
	dz_u16 mnem;       /* DZ_MN_*                                           */
	dz_u16 form;       /* id of the exact encoding form                     */
	dz_u8  opcode;     /* opcode byte                                       */
	dz_u8  modrm;      /* raw ModRM                                         */
	dz_u8  sib;        /* raw SIB                                           */
	dz_u8  szs;        /* packed sizes: use DZ_OSZ / DZ_ASZ / DZ_VL         */
	dz_u32 ext;        /* REX / REX2 / VEX / EVEX bits, one canonical layout */
	dz_u16 pfx;        /* DZ_PFX_* bits                                     */
	dz_u8  seg;        /* segment of the memory operand: 0..5 = ES CS SS DS FS GS, 0xFF none */
	dz_u8  flags;      /* DZ_IF_* bits                                      */
	dz_u8  reg;        /* ModRM.reg with extension bits, 0..31              */
	dz_u8  rm;         /* ModRM.rm with extension bits, 0..31               */
	dz_u8  base;       /* memory base register number, 0xFF none, 0xFE rip  */
	dz_u8  index;      /* memory index register number, 0xFF none           */
	dz_u8  scale;      /* log2 of the index scale, 0..3                     */
	dz_u8  vvvv;       /* VEX/EVEX "vvvv" register number, 0..31            */
	dz_u8  err;        /* DZ_ERR_* reason when the call failed              */
	dz_u8  imm_cls;    /* DZ_IC_* immediate class                           */
	dz_i64 disp;       /* raw displacement, sign-extended, disp8*N applied  */
	dz_i64 imm;        /* immediate, sign-extended                          */
};
```

`flags` bits:

| Bit | Set when |
|---|---|
| `DZ_IF_MODRM` | A ModRM byte is present |
| `DZ_IF_SIB` | A SIB byte is present |
| `DZ_IF_MEM` | The instruction has a memory operand |
| `DZ_IF_RIPREL` | The memory operand is RIP-relative |
| `DZ_IF_REL` | `imm` is a relative branch displacement |
| `DZ_IF_VSIB` | The index register is a vector register (gather/scatter) |
| `DZ_IF_BCST` | EVEX embedded broadcast is in use |

`pfx` bits: `DZ_PFX_66`, `DZ_PFX_67`, `DZ_PFX_LOCK`, `DZ_PFX_F3`, `DZ_PFX_F2`,
`DZ_PFX_SEG` (a 3-bit field at bits 7:5: 0 none, 1..6 = ES CS SS DS FS GS),
`DZ_PFX_REX`, `DZ_PFX_REX2`, `DZ_PFX_VEX`, `DZ_PFX_EVEX`, `DZ_PFX_XOP`,
`DZ_PFX_2E`, `DZ_PFX_3E`. The last two say a `2E` / `3E` byte was seen (branch
hints; `3E` is also the CET `notrack` prefix). In 64-bit mode those bytes do
not change `DZ_PFX_SEG`.

`enc` holds the encoding space in the high nibble (`DZ_ENC_LEGACY`,
`DZ_ENC_VEX`, `DZ_ENC_EVEX`, `DZ_ENC_XOP`) and the opcode map in the low nibble.

`imm_cls` and what `imm` holds for each class:

| `imm_cls` | Immediate | `imm` holds |
|---|---|---|
| `DZ_IC_NONE` | none | 0 |
| `DZ_IC_IB`, `DZ_IC_IW`, `DZ_IC_ID` | 8, 16, 32 bits | the value, sign-extended |
| `DZ_IC_IZ` | 16 or 32 bits by operand size | the value, sign-extended |
| `DZ_IC_IV` | 16, 32 or 64 bits by operand size | the value, sign-extended |
| `DZ_IC_REL8`, `DZ_IC_RELZ` | relative branch | the displacement, sign-extended |
| `DZ_IC_MOFFS` | absolute memory offset | the raw address |
| `DZ_IC_ABS64` | `JMPABS` target | the raw address |
| `DZ_IC_FAR` | far pointer | `offset | selector << 32` |
| `DZ_IC_ENTER` | `ENTER` | `imm16 | imm8 << 16` |
| `DZ_IC_IB_IB` | two `imm8` (SSE4a) | `first | second << 8` |

Accessors:

```c
DZ_OSZ(insn)      /* operand size in bits: 16, 32 or 64         */
DZ_ASZ(insn)      /* address size in bits: 16, 32 or 64         */
DZ_VL(insn)       /* vector length in bits: 128, 256 or 512     */
DZ_X_W(insn)      /* REX.W / VEX.W / EVEX.W                     */
DZ_X_PP(insn)     /* mandatory prefix: 0 none, 1 66, 2 F3, 3 F2 */
DZ_X_MASK(insn)   /* EVEX opmask register number, 0 = none      */
DZ_X_Z(insn)      /* EVEX zeroing                               */
DZ_X_B(insn)      /* EVEX broadcast / rounding bit, or APX ND   */
DZ_X_LL(insn)     /* EVEX L'L, or the rounding mode             */
DZ_X_NF(insn)     /* APX no-flags                               */
DZ_X_SCC(insn)    /* APX CCMP/CTEST source condition code       */
DZ_X_DFV(insn)    /* APX CCMP/CTEST default flag values         */
```

### Why a decode failed

When `dz_decode` returns `DZ_E_INVALID`, `insn->err` holds one of the reasons
below. `DZ_ERR_*` values are reasons stored in `insn->err`; they are a
different number space from the negative `DZ_E_*` return codes and must not be
compared with them. `DZ_ERR_NONE` (0) means success.

| `err` | Meaning |
|---|---|
| `DZ_ERR_UD_OPCODE` | No such opcode |
| `DZ_ERR_UD_MODE` | Not valid in this machine mode |
| `DZ_ERR_UD_FILTER` | Opcode exists, but not with this ModRM / prefix / W / L combination |
| `DZ_ERR_UD_FEATURE` | Disabled by a `DZ_F_*` flag |
| `DZ_ERR_PFX_LOCK` | `LOCK` on an instruction that does not allow it |
| `DZ_ERR_PFX_MAND` | A prefix that is illegal here (`66`/`F2`/`F3`/`LOCK` before VEX or EVEX) |
| `DZ_ERR_PFX_REX2` | REX2 on an instruction that forbids it |
| `DZ_ERR_VEX_RSVD` | Reserved VEX/EVEX bits set |
| `DZ_ERR_EVEX_MASK` | Illegal mask or zeroing use |
| `DZ_ERR_EVEX_BCST` | Illegal broadcast, rounding or SAE use |
| `DZ_ERR_REG` | Illegal register |
| `DZ_ERR_MODRM` | Register form where memory is required, or the reverse |
| `DZ_ERR_APX` | Illegal APX payload (ND, NF, SCC) |

`DZ_ERR_TRUNC` and `DZ_ERR_LONG` mirror the return codes.

## 6. Operands and instruction detail

```c
int    dz_ops(const struct dz_insn *insn, struct dz_op *ops, dz_u32 max_ops);
void   dz_detail(const struct dz_insn *insn, struct dz_info *info);
dz_u64 dz_target(const struct dz_insn *insn, dz_u64 addr);
```

These work from the decoded `struct dz_insn` alone. The original code bytes are
not needed again, and nothing is computed until asked for.

### `dz_ops`: explicit operands

Writes up to `max_ops` operands (an instruction has at most `DZ_MAX_OPS` = 5)
and returns the number the instruction has. Operands appear in Intel order,
destination first.

```c
struct dz_op {          /* 16 bytes */
	dz_u8  kind;        /* DZ_OP_*                                     */
	dz_u8  size;        /* operand size in bytes, 0 = unsized          */
	dz_u8  acc;         /* DZ_ACC_* access bits                        */
	dz_u8  attr;        /* memory only: DZ_OA_* bits                   */
	dz_u16 reg;         /* register id, or memory base register id     */
	dz_u16 index;       /* memory index register id                    */
	dz_i64 val;         /* immediate, displacement or target           */
};
```

| `kind` | `reg` | `index` | `val` |
|---|---|---|---|
| `DZ_OP_REG` | the register | | |
| `DZ_OP_MEM` | base, `DZ_R_NONE` if absent, `DZ_R_RIP` if RIP-relative | index, `DZ_R_NONE` if absent | displacement; with a `DZ_R_RIP` base, the address it names (see the note below) |
| `DZ_OP_IMM` | | | value |
| `DZ_OP_REL` | | | branch target (see the note below) |
| `DZ_OP_FAR` | | | `offset | selector << 32` |

**Branch and RIP-relative targets.** `dz_ops` reports a branch target or a
RIP-relative address relative to the instruction's own address, as if the
instruction sat at address 0 (displacement + instruction length). Use
`dz_target` for the real address. `insn.disp` always holds the raw
displacement.

A register id is `class << 8 | number`: `DZ_R_RAX`, `DZ_R_EAX`, `DZ_R_AL`,
`DZ_R_XMM0`, `DZ_R_ZMM31`, `DZ_R_K1`, `DZ_R_R31`, `DZ_R_CR0`, and so on.
`reg >> 8` is one of `DZ_RC_GPR8`, `DZ_RC_GPR8H`, `DZ_RC_GPR16`, `DZ_RC_GPR32`,
`DZ_RC_GPR64`, `DZ_RC_SEG`, `DZ_RC_XMM`, `DZ_RC_YMM`, `DZ_RC_ZMM`, `DZ_RC_MM`,
`DZ_RC_K`, `DZ_RC_ST`, `DZ_RC_TMM`, `DZ_RC_CR`, `DZ_RC_DR`, `DZ_RC_BND`,
`DZ_RC_IP`, `DZ_RC_BSR`. `dz_reg_name` (section 7) gives the text.

`acc` bits: `DZ_ACC_R` read, `DZ_ACC_W` written, `DZ_ACC_RW` both.
`DZ_ACC_CR` / `DZ_ACC_CW` mean conditionally read / written: the access may not
happen (a `cmovcc` destination, a masked store).

`attr` bits, for memory operands:

| Mask | Meaning |
|---|---|
| `DZ_OA_SCALE` (bits 1:0) | log2 of the index scale; the scale is `1 << (attr & DZ_OA_SCALE)` |
| `DZ_OA_SEG` (bits 4:2) | segment override: 0 none, 1..6 = ES CS SS DS FS GS |
| `DZ_OA_BCST` | EVEX embedded broadcast; `size` is then the element size |
| `DZ_OA_A32` | address-size override |

**What `size` means.** For a register it is the register's width. For memory it
is the number of bytes accessed, and 0 where there is no fixed number: `lea`,
tile memory, anything over 255 bytes. Immediates, relative and far operands
give their encoded size.

**What is listed.** The operands an assembler listing shows, with these cases
worth knowing:

- Implicit registers (`rax` in `mul`, the string registers in `movs`) are not
  listed. `dz_detail` counts them. The accumulator in `add eax, imm` is listed.
- `st0` is listed only in the two-register x87 forms.
- The implicit `xmm0` of `pblendvb`, `blendvps`, `blendvpd` and `sha256rnds2`
  is listed.
- The fixed registers of the SVM and SNP instructions are not listed.
- Hint NOPs list their r/m operand with no access bits, and `lea`'s memory
  operand has none either, since nothing is accessed.
- A far pointer is one operand. The `jmpabs` target is a `DZ_OP_IMM`.
- An immediate is zero-extended where the instruction treats it as unsigned
  (shift counts, predicates) and sign-extended otherwise.
- Under an opmask, a merged destination register is read and conditionally
  written, and a masked memory destination is conditionally written.
- `vp2intersect` names the even register of the mask pair it writes.

### `dz_target`: where it points

```c
if (insn.flags & DZ_IF_REL)
	branch_to = dz_target(&insn, addr);
if (insn.flags & DZ_IF_RIPREL)
	data_at = dz_target(&insn, addr);
/* 48 8B 05 10 00 00 00 at 0x1000  ->  0x1017 */
```

Returns the branch target, the absolute address of a RIP-relative operand, or
the absolute address in a `moffs` or `JMPABS` instruction. Returns 0 when the
instruction has none of these. To tell that apart from a real target of 0,
test `insn.flags & (DZ_IF_REL | DZ_IF_RIPREL)` and, for the absolute forms,
`insn.imm_cls == DZ_IC_MOFFS || insn.imm_cls == DZ_IC_ABS64`.

### `dz_detail`: what it touches

```c
struct dz_info {        /* 48 bytes */
	dz_u32 gpr_rd, gpr_wr;     /* bit n = general register n (0..31)       */
	dz_u32 vec_rd, vec_wr;     /* bit n = vector register n (0..31)        */
	dz_u32 fl_test;            /* RFLAGS bits read                         */
	dz_u32 fl_mod;             /* RFLAGS bits written from the result      */
	dz_u32 fl_set, fl_clr;     /* RFLAGS bits forced to 1 / to 0           */
	dz_u32 fl_undef;           /* RFLAGS bits left undefined               */
	dz_u16 isa;                /* DZ_ISA_* instruction-set id              */
	dz_u8  cat;                /* DZ_CAT_* category                        */
	dz_u8  cpl;                /* highest-numbered ring that may run it: 3 = any, 0 = kernel only */
	dz_u8  k_rd, k_wr;         /* opmask registers read / written          */
	dz_u8  x87;                /* low nibble: C0..C3 modified; high nibble: C0..C3 undefined */
	dz_u8  misc;               /* DZ_MISC_* bits                           */
	dz_u16 pfx_ok;             /* optional prefixes accepted, DZ_PFX_* positions */
	dz_u16 rsvd;
};
```

- The register masks include implicit registers (for example `RSP` for `push`,
  `RAX` and `RDX` for `mul`).
- Flag masks use the real `RFLAGS` bit positions (`DZ_FL_CF` = bit 0,
  `DZ_FL_ZF` = bit 6, ...).
- `misc` bits: `DZ_MISC_MEM_RD`, `DZ_MISC_MEM_WR`, `DZ_MISC_PUSH`,
  `DZ_MISC_POP`, `DZ_MISC_PRIV`, `DZ_MISC_SERIAL`.
- `misc` counts the stack: `push` writes memory and `pop` reads it.
- `cat` is one of `DZ_CAT_OTHER`, `DZ_CAT_CALL` (indirect calls included),
  `DZ_CAT_RET`, `DZ_CAT_JMP`, `DZ_CAT_JCC`, `DZ_CAT_JMP_IND`, `DZ_CAT_INT`,
  `DZ_CAT_SYSTEM`, `DZ_CAT_NOP`. The 304 `DZ_ISA_*` ids are generated from
  XED's instruction-set names and listed in the header.
- A shift by an immediate count of 0 reports no flag changes.
- The old value of a `cmovcc` destination is not in `gpr_rd`.

```c
struct dz_insn insn;
struct dz_op op[DZ_MAX_OPS];
struct dz_info info;
int i, nops;

if (dz_decode(&insn, ptr, avail, DZ_64) > 0) {
	nops = dz_ops(&insn, op, DZ_MAX_OPS);
	for (i = 0; i < nops; i++)
		if (op[i].kind == DZ_OP_MEM && (op[i].acc & DZ_ACC_W))
			writes_memory = 1;

	dz_detail(&insn, &info);
	if (info.gpr_wr & (1u << 4))
		changes_rsp = 1;
}
```

## 7. Formatting text

```c
int dz_format(char *dst, dz_usize cap, const struct dz_insn *insn, dz_u64 addr, dz_u32 fmt);
int dz_mnem_name(dz_u32 mnem, char *dst, dz_usize cap);
int dz_reg_name(dz_u32 reg, char *dst, dz_usize cap);
```

Each writes at most `cap` bytes, always terminates the string when `cap > 0`,
and returns the length the full text needs (like `snprintf`). `DZ_FMT_MAX`
(192) is large enough for any instruction, `DZ_NAME_MAX` (24) for any mnemonic
or register name.

`addr` is the address of the instruction; it is used to print branch targets
and RIP-relative operands as absolute addresses.

`fmt` is one syntax (`DZ_FMT_INTEL`, which is 0, or `DZ_FMT_ATT`) OR-ed with
any of the option bits:

| `fmt` | Effect |
|---|---|
| `DZ_FMT_INTEL` | Intel syntax that NASM accepts (default) |
| `DZ_FMT_ATT` | Reserved for AT&T syntax. Prints Intel syntax for now. |
| `DZ_FMT_UPPER` | Option: upper-case mnemonics and registers |
| `DZ_FMT_RELADDR` | Option: print branch targets as `$+n` |
| `DZ_FMT_SIZES` | Option: always print memory size keywords (`qword [..]`) |

Sample output:

```
mov rax, [rsp+0x8]
lock xadd [rdi], rcx
vaddps zmm0{k1}{z}, zmm0, zmm1
vaddpd zmm1, zmm2, zmm3, {rn-sae}
{nf} add rax, rbx, rcx
```

- A memory size keyword is left out when a register operand shows the size, and
  printed when the text would otherwise be ambiguous.
- `lock` is always printed. Other prefixes appear only where they mean
  something. `o16`, `o32`, `o64`, `a16` and `a32` appear when no operand shows
  the size.
- When `cap` is 144 or more, bytes after the terminator but inside `cap` may be
  overwritten.
- An unknown mnemonic id prints `(bad)`; an unknown register id prints an empty
  string.

The formatter uses no `printf`, no varargs and no division.

## 8. Mnemonic ids

`DZ_MN_*` ids are Intel XED's instruction-class names with three adjustments:

1. `_NEAR` is dropped: `DZ_MN_RET`, `DZ_MN_CALL`. The far forms keep XED's
   suffix: `DZ_MN_RET_FAR`, `DZ_MN_CALL_FAR`, `DZ_MN_JMP_FAR`.
2. XED's `*_LOCK` and `REP_*` / `REPE_*` / `REPNE_*` classes have no id of
   their own: the base mnemonic is used, and the prefix is in `insn.pfx`.
3. Where XED adds a suffix to separate two instructions that share one
   assembler spelling, the suffix is kept: `DZ_MN_MOVSD` is the string move and
   `DZ_MN_MOVSD_XMM` the SSE2 one (likewise `DZ_MN_CMPSD` /
   `DZ_MN_CMPSD_XMM`). Both print as `movsd`.

Everything else is XED's name unchanged: `DZ_MN_MOV`, `DZ_MN_JZ`, `DZ_MN_JNBE`,
`DZ_MN_VADDPS`, `DZ_MN_CCMPB`. The other common spellings are provided as
aliases (`DZ_MN_JE`, `DZ_MN_JA`, `DZ_MN_CMOVE`, ...). `DZ_MN_INVALID` is 0.
`DZ_MN_*` and `DZ_R_*` values do not depend on configuration macros.

`dz_format` and `dz_mnem_name` print the assembler spelling (`ret`, `retf`,
`movsd`), not the id name.

```c
int dz_mnem_find(const char *name, dz_usize len);   /* needs DZ_CFG_NAME_LOOKUP */
```

returns the `DZ_MN_*` id for a mnemonic's text, or `DZ_MN_INVALID` (0) if
unknown. When two ids print the same text it returns the lower id. The name must be in
lower case.

## 9. Not written yet: encoding

`dizam.h` also declares an encoder (`dz_enc`), an emitter with labels
(`struct dz_asm`) and helpers that move or patch code (`dz_reloc`, `dz_jmp_to`,
`dz_retarget`). None of them has an implementation: a program that calls one
does not link. The intended API is in PLAN.md, appendix A.

## 10. Memory use

| | |
|---|---|
| Heap | None |
| Writable globals | None |
| Stack | At most 256 bytes in any one function, no recursion |
| Your side | 48 bytes per `struct dz_insn`; 80 for five operands; 48 for `struct dz_info`; up to 192 for text |
| Read-only data and code | 4 to 98 KB in the program, by configuration (section 16) |

## 11. AVX-512 and APX

Masking, zeroing, broadcast and rounding are not operands. They are in
`struct dz_insn`, and `dz_format` prints them:

```c
if ((insn.enc >> 4) == DZ_ENC_EVEX) {
	mask    = DZ_X_MASK(&insn);     /* 0 = no mask */
	zeroing = DZ_X_Z(&insn);
	bits    = DZ_VL(&insn);         /* 128, 256, 512 */
}
```

| Bytes | Text |
|---|---|
| `62 F1 7C C9 58 C1` | `vaddps zmm0{k1}{z}, zmm0, zmm1` |
| `62 F1 74 58 58 00` | `vaddps zmm0, zmm1, [rax]{1to16}` |
| `62 F1 ED 18 58 CB` | `vaddpd zmm1, zmm2, zmm3, {rn-sae}` |
| `D5 18 01 C8` | `add r16, rcx` |
| `62 F4 FC 1C 01 CB` | `{nf} add rax, rbx, rcx` |
| `62 F4 C4 02 39 D8` | `ccmpb {dfv=of} rax, rbx` |

`dz_ops` returns an APX new data destination as the first operand, so a
three-operand `add` decodes to three operands. An instruction that ignores the
vector length, such as a scalar one, reports 128 bits.

## 12. Freestanding use

The header is written so that the compiler has nothing to call:

- No `#include`, no libc function, no floating point.
- No structure is zeroed or copied as a whole inside the library, so no
  `memset`/`memcpy` call is generated.
- No 64-bit division, multiply or variable 64-bit shift on 32-bit hosts, so
  those builds need no `_alldiv`/`__udivdi3`-style helper.
- No stack frame above 256 bytes, no recursion, no `alloca`: no stack probe.
- No `switch`, so no jump table and no relocation for one.
- All tables are plain integers with no pointers: zero relocations.
- No function pointers, no mutable globals, no init function.

This is checked, not assumed. `tools/dz_audit.py` compiles the header in 305
combinations of compiler, target and options and fails on any undefined symbol,
any relocation in the tables or any indirect jump. See PLAN.md, section 9. The
kernel, driver and UEFI notes below follow from that; no complete driver or
module has been built yet.

Some build options make a compiler insert calls that no header can prevent.
These apply to every compiler:

- AddressSanitizer, gcov `--coverage`, `-fsplit-stack`: do not use them on the
  implementation file in a freestanding build.
- MSVC `/JMC` (Just My Code) and `/Gh` / `/GH`: turn them off for that file.
- On GCC and Clang, `-pg` / `-mfentry` / `-finstrument-functions`, UBSan and
  sanitizer coverage can be switched off per function through `DZ_FN_ATTR`.

### Linux kernel module

```c
/* dz_impl.c */
#define DZ_IMPLEMENTATION
#include "dizam.h"
```

Add `dz_impl.o` to the module's objects, and configuration macros to the
Makefile so every file sees the same ones (`ccflags-y += -DDZ_NO_FORMAT`).
`DZ_FN_ATTR` can carry `notrace` or `noinstr` when decoding in restricted
contexts:

```c
#define DZ_FN_ATTR noinstr
```

`noinstr` implies `noinline` and moves every dizam implementation function
into `.noinstr.text`, so internal helpers become real calls. Use `notrace` when only
the ftrace hook has to go.

### Windows kernel driver

Compile the implementation file with `/kernel` and `/JMC-`, with no
AddressSanitizer and no `/Gh` / `/GH` profiling hooks on that file.

### UEFI

```
clang --target=x86_64-unknown-windows -ffreestanding -c dz_impl.c
lld-link /subsystem:efi_application /nodefaultlib /entry:efi_main dz_impl.obj main.obj /out:app.efi
```

### Position-independent blobs

On x86-64 the tables are reached RIP-relative whenever the code is compiled
position-independent: always on Windows (COFF) and Mach-O, and on ELF with
`-fPIC` or `-fPIE`. A non-PIC ELF build (`-fno-pic`, `-fno-pie`,
`-mcmodel=kernel`) addresses the tables absolutely and is not relocatable.
Position-independent code stays position-independent as long as the tables
travel with it. Put them in the code section:

```c
#define DZ_TABLE_ATTR __attribute__((section(".text")))
```

- This moves dizam's table only. A compiler may still place constants of its
  own (vector constants, lookup tables built from compare chains) in
  `.rodata*` / `.rdata`. For a blob, either keep those sections with the code
  (a linker script that merges `*(.rodata*)` into `.text`) or confirm there are
  none: `llvm-objdump -r dz_impl.o` must show no relocation from `.text` to any
  other section. `-mgeneral-regs-only` and `-fno-jump-tables` avoid the usual
  cases.
- GCC accepts the attribute with an assembler warning (`Ignoring changed
  section attributes for .text`), which is fatal under `-Wa,--fatal-warnings`.
- On Mach-O use `section("__TEXT,__text")`.
- On MSVC put `#pragma section(".text", read, execute)` before the include and
  `#define DZ_TABLE_ATTR __declspec(allocate(".text"))` (accepted by clang-cl;
  not yet run under real MSVC).

32-bit Windows targets have no position-independent code generation: MSVC has
no such mode, clang rejects `-fPIC` for `i686-pc-windows-msvc`, and MinGW
accepts the flag but still emits absolute relocations. For a relocation-free
32-bit blob either compile for an ELF target
(`clang --target=i686-unknown-linux-gnu -fPIC`) and link before extracting, or
supply the table address at run time:

```c
#define DZ_TABLE_BASE my_table_addr()
```

### Big-endian and strict-alignment hosts

```c
#define DZ_PORTABLE_LOADS
```

switches every multi-byte read and write to byte-by-byte composition, so dizam
can disassemble x86 code on any host.

## 13. Configuration macros

Define these before including the header. All default to off.

`DZ_STATIC`, `DZ_API`, `DZ_USE_STDINT`, `DZ_LEN_ONLY` and every `DZ_NO_*` /
`DZ_CFG_*` macro must be defined identically in every file that includes `dizam.h`; a compiler
`-D` option is the simplest way. `DZ_FN_ATTR`, `DZ_TABLE_ATTR`,
`DZ_TABLE_BASE` and `DZ_PORTABLE_LOADS` matter only in the
implementation file.

| Macro | Effect |
|---|---|
| `DZ_IMPLEMENTATION` | Emit the code and tables in this translation unit |
| `DZ_STATIC` | Make every function `static` |
| `DZ_API` | Override the linkage of public functions (default `extern`) |
| `DZ_FN_ATTR` | Extra attributes on every implementation function |
| `DZ_TABLE_ATTR` | Section or alignment attribute for the table object |
| `DZ_TABLE_BASE` | Expression giving the table address at run time |
| `DZ_USE_STDINT` | Take integer types from `<stdint.h>` / `<stddef.h>` |
| `DZ_PORTABLE_LOADS` | Byte-wise loads and stores |

Dropping parts to save space:

| Macro | Removes |
|---|---|
| `DZ_NO_FORMAT` | `dz_format`, the name functions and their tables |
| `DZ_NO_DETAIL` | The above, `dz_ops`, `dz_detail` and their tables |
| `DZ_LEN_ONLY` | Everything except `dz_len` |

Extras:

| Macro | Adds |
|---|---|
| `DZ_CFG_NAME_LOOKUP` | `dz_mnem_find`, and 5 KB of tables |

Reserved, with no effect yet: `DZ_NO_VEX`, `DZ_NO_EVEX`, `DZ_NO_AMD`,
`DZ_NO_ENCODER`, `DZ_CFG_ATT`, `DZ_CFG_SELFTEST`, `DZ_CFG_KNC`,
`DZ_CFG_DRAFT`.

These are compile-time switches. Run-time behaviour is always a `DZ_F_*` flag
in the mode word.

## 14. Instruction coverage

The tables are generated from Intel XED, pinned at `v2026.11.29`, plus small
overlays. The library version is available at run time and compile time; the XED version
is stated in the header's table comment:

```c
dz_u32 v = dz_version();                 /* DZ_VERSION: major << 16 | minor << 8 | patch */

```

| Encoding space | Contents |
|---|---|
| Legacy maps 0, `0F`, `0F 38`, `0F 3A` | 8086 through current, x87, MMX, SSE..SSE4.2, AES, SHA, system |
| 3DNow! (`0F 0F`) | AMD 3DNow! |
| VEX maps 1, 2, 3, 5, 7 | AVX, AVX2, FMA, F16C, BMI1/2, AVX-VNNI, AVX-IFMA, AMX and others |
| EVEX maps 1, 2, 3, 5, 6 | AVX-512 (all subsets), AVX10.1, AVX10.2 |
| EVEX maps 1, 2, 3, 7 (promoted VEX forms) | APX versions of KMOV, BMI, CMPccXADD, AMX tile and MSR-immediate instructions: `r16`..`r31`, NF |
| EVEX map 4 | APX promoted legacy instructions: NDD, NF, ZU, CCMP/CTEST, PUSH2/POP2 |
| REX2 (`D5`) | APX registers `r16`..`r31` on legacy instructions, `JMPABS` |
| XOP maps 8, 9, A | AMD XOP |

Defaults for the cases where "valid" is a matter of policy:

| Case | Default | Change with |
|---|---|---|
| Intel vs AMD differences | Intel | `DZ_F_AMD` |
| APX (`D5`, EVEX map 4, promoted EVEX forms, `r16`..`r31`) | On | `DZ_F_NO_APX` |
| MPX | Off | `DZ_F_MPX` |
| CET, hint NOPs, `POPCNT`/`LZCNT`/`TZCNT` | On | `DZ_F_NO_CET`, `DZ_F_NO_HINTS`, `DZ_F_NO_ABM` |
| Undocumented aliases | Decoded | `DZ_F_DOC_ONLY` |
| AMD-only instructions | Included | |
| Knights Corner, draft extensions | Excluded | |

Some byte sequences that decoders commonly get wrong, and what dizam does:

| Bytes (mode) | Result |
|---|---|
| `48 66 89 C8` (64) | 4 bytes, `mov ax, cx`. A REX prefix followed by another prefix is ignored. |
| `66 F3 0F B8 C1` (64) | `popcnt ax, cx`. `F3` selects the instruction, `66` still sets the size. |
| `66 E8 ..` (64) | 6 bytes on Intel, 4 with `DZ_F_AMD`. |
| `66 48 05 ..` (64) | 7 bytes. REX.W beats `66`. |
| `67 A1 ..` (64) | 6 bytes. The address is 4 bytes wide under `67`. |
| `C4 04 24` (32) | `les eax, [esp]`, not a VEX prefix. |
| `C5 F8 77` (32) | `vzeroupper`. |
| `0F 20 00` (64) | 3 bytes, `mov rax, cr0`. The ModRM `mod` field is ignored. |
| `41 90` (64) | `xchg r8d, eax`, not `nop`. |
| `49 8B 04 24` (64) | `mov rax, [r12]`. `r12` as base needs a SIB byte. |
| `D5 00 A1` + 8 bytes (64) | `jmpabs`, 11 bytes. |

## 15. The smoketest

`dz_smoke.c` is one file that checks the whole decoder. It needs only `dizam.h`
and a C compiler.

```
gcc      -O2 -o dz_smoke     dz_smoke.c
clang    -O2 -o dz_smoke.exe dz_smoke.c
clang-cl /O2 dz_smoke.c /Fe:dz_smoke.exe
```

```
dz_smoke              run everything (about 2 seconds)
dz_smoke -q           quick: a sample of the enumeration and random strings
dz_smoke -g dec.evex  run one group; -g dec runs all dec.* groups
dz_smoke -v           print every failure, not just the first five
dz_smoke -m           print the configuration it was built with
```

It prints one line per group and a summary. The exit code is 0 when every group
passes, 1 on a failure and 2 on a usage error.

It tests the configuration it is built with. Build it again as C++, or with
`-DDZ_PORTABLE_LOADS`, `-DDZ_CFG_NAME_LOOKUP`, `-DDZ_NO_FORMAT`,
`-DDZ_NO_DETAIL` or `-DDZ_LEN_ONLY`, to cover those. Groups that are compiled
out print `[SKIP]`. With `-DDZ_SMOKE_GUARD` every input ends at an inaccessible
page, so reading past the buffer faults.

| Group | What it checks |
|---|---|
| `dec.*` | Length, mnemonic and text, per encoding space |
| `api`, `fields` | Layouts and constants; every member of `struct dz_insn` |
| `cover` | Every instruction row is reached |
| `ops`, `detail`, `target` | Operands, register and flag effects, addresses |
| `fmt`, `fmt.cap`, `names` | Format options, every buffer size, names |
| `edge` | Hard cases and each implemented `DZ_F_*` flag |
| `tier`, `trunc`, `init` | `dz_len` and `dz_decode` agree; truncated input; every output byte is written |
| `enum`, `rand` | 12 million enumerated encodings against checksums; 2 million random strings |
| `guard` | Only with `DZ_SMOKE_GUARD` |

Expected values come from Intel XED's data through a separate Python decoder,
never from `dizam.h`. NASM, GNU objdump or llvm-objdump confirms 8,321 of the
8,698 `dec.*` vectors. Register and flag effects have no such confirmation.
`tools/dz_vec.py` writes the vectors, and `tests/smoke_mutate.py` breaks the
header on purpose to check that the smoketest notices.

## 16. Size and speed

Measured on an i9-14900KS, one pinned core, Windows 11, `-O2`, over the first
8 MiB of a real code section (2,033,512 instructions). Your numbers will
differ.

| Call | clang, ns per instruction |
|---|---|
| `dz_len` | 7.5 |
| `dz_id` | 11 |
| `dz_decode` | 18 |
| `dz_ops` | 13 on top of decode |
| `dz_detail` | 17 on top of decode |
| `dz_format` | 18 on top of decode |

On the same input HDE64 takes 13.8 ns (the 2009 version shipped with MinHook
1.3.3) and 15.1 ns (MinHook's current version). The older one gets the length
of about 4.5% of instructions wrong in a binary that uses AVX.

With gcc, `dz_len` takes 8.3 ns, `dz_id` 14.7 and `dz_decode` 20.3. Code full of
AVX is slower: 9, 14 and 23 ns with clang.

What dizam adds to a finished program (x86-64 Windows, clang `-Os`):

| Configuration | Added |
|---|---|
| Everything | 98 KB |
| `DZ_NO_FORMAT` | 74 KB |
| `DZ_NO_DETAIL` | 46 KB |
| `DZ_LEN_ONLY` | 4 KB |

Most of that is one table object, so its size follows the macros and not which
functions you call. Define `DZ_IMPLEMENTATION` in one file only, or each copy
adds the tables again.

| Structure | Bytes |
|---|---|
| `struct dz_insn` | 48 |
| `struct dz_op` | 16 |
| `struct dz_info` | 48 |

## 17. Coming from HDE32 / HDE64

```c
/* HDE64 */
hde64s hs;
unsigned len = hde64_disasm(code, &hs);
if (hs.flags & F_ERROR) ...

/* dizam */
struct dz_insn insn;
int len = dz_decode(&insn, code, avail, DZ_64);
if (len < 0) ...
```

If only the length is needed, `dz_len(code, avail, DZ_64)` replaces the whole
thing and needs no structure. It is about twice as fast as HDE64, and larger:
see section 16.

| HDE64 | dizam |
|---|---|
| `hde32_disasm` / `hde64_disasm` | one function, mode argument `DZ_32` / `DZ_64` |
| no buffer length | `avail` is required; see "Choosing `avail`" in section 5 |
| `hs.len` | return value, `insn.len` |
| `hs.opcode`, `hs.opcode2` | `insn.opcode`, with the map in `insn.enc` |
| `hs.modrm`, `hs.sib` | `insn.modrm`, `insn.sib` |
| `hs.modrm_mod` | `insn.modrm >> 6` |
| `hs.modrm_reg`, `hs.modrm_rm` | `insn.reg`, `insn.rm` (these include the REX/VEX/EVEX extension bits) |
| `hs.sib_scale`, `hs.sib_index`, `hs.sib_base` | `insn.scale`; the raw fields are `(insn.sib >> 3) & 7` and `insn.sib & 7`. `insn.index` / `insn.base` are the resolved register numbers (extension bits included, 0xFF when absent, `base` set even without a SIB byte) |
| `hs.imm.imm8/16/32/64` | `insn.imm` (already sign-extended), size in `insn.imm_sz` |
| `hs.disp.disp8/16/32` | `insn.disp` (already sign-extended), size in `insn.disp_sz` |
| `hs.rex` | `insn.pfx & DZ_PFX_REX` says a REX prefix is in effect; the raw byte is not stored |
| `hs.rex_w/r/x/b` | `DZ_X_W(&insn)`; the R/X/B bits are folded into `reg`/`index`/`base`/`rm` |
| `hs.p_66`, `hs.p_67`, `hs.p_lock`, `hs.p_rep`, `hs.p_seg` | bits in `insn.pfx` |
| `hs.flags & F_RELATIVE` | `insn.flags & DZ_IF_REL`; target from `dz_target` |
| `hs.flags & F_MODRM`, `F_SIB` | `insn.flags & DZ_IF_MODRM`, `DZ_IF_SIB` |
| `F_ERROR_OPCODE` | `DZ_E_INVALID`, `insn.err` = `DZ_ERR_UD_*` |
| `F_ERROR_LENGTH` | `DZ_E_LONG` or `DZ_E_TRUNC` |
| `F_ERROR_LOCK` | not reported yet; planned for `DZ_F_STRICT` |
| `F_ERROR_OPERAND` | `DZ_E_INVALID` where no such form exists |

What changes in behaviour, compared with the classic 2009 HDE64:

- **HDE always returns a length, even with `F_ERROR` set.** `dz_decode` and
  `dz_len` return a negative code instead, so `p += hde64_disasm(p, &hs)` must
  not be ported literally: check for `< 0` first. On `DZ_E_INVALID`, `insn.len`
  holds the length when the structure is known (0 otherwise). `DZ_F_LAX` makes
  `dz_decode` return that length directly, but `DZ_E_TRUNC` and `DZ_E_LONG` are
  still negative. Step as in the loop of section 5.
- HDE reports an illegal `LOCK`. dizam does not yet.
- VEX, EVEX, XOP, REX2 and the `0F 38` / `0F 3A` maps are decoded. Classic HDE64
  reports these as errors or returns the wrong length, which affects SSSE3,
  SSE4, AES, AVX and newer code.
- `66` together with REX.W, the `67` prefix in 64-bit mode, and `ENTER` are
  sized correctly.
- A truncated buffer is reported instead of read past.

## 18. Gotchas

- **Test results with `< 0`.** Zero is a valid success for several functions
  (section 4).
- **Never pass `avail` = 15 "to be safe".** Pass the bytes that are really
  readable (section 5, "Choosing `avail`").
- **Form ids are per build.** `insn.form` is only meaningful for the exact
  `dizam.h` it came from.
  Never store them in a file.
- **`DZ_OP_REL` and RIP-relative `val` values from `dz_ops` are relative to
  address 0.** Use `dz_target` for a real address, or add the instruction
  address yourself.
- **After `dz_id`, call `dz_fill`** before using operands, targets or text
  (section 5).
- **Register numbers versus register ids.** `insn.reg` and `insn.rm` are plain
  numbers (0..31) whose class depends on the instruction. `struct dz_op.reg` is
  a full id with a class. Use `dz_ops` when the class matters.
- **Byte registers.** Numbers 4..7 mean `SPL BPL SIL DIL` when a REX, REX2 or
  EVEX prefix is present and `AH CH DH BH` otherwise. `dz_ops` resolves this.
- **16-bit mode** models a 16-bit code segment. Real-mode and virtual-8086
  restrictions are not enforced.
- **APX and AVX10.2** follow Intel's documents. No CPU was available to check
  against.
- **`/JMC` on MSVC** must be turned off for the implementation file in
  freestanding builds.

## 19. Licence

MIT; see [LICENSE](LICENSE).

The instruction tables in `dizam.h` are derived from Intel XED's data files,
modified. XED is Apache-2.0. The header carries both licence texts, so copying
that one file is enough; keep them when you do. Apache-2.0 is generally treated
as incompatible with GPLv2-only code such as the Linux kernel, so take advice
before shipping dizam inside a GPLv2-only project.
