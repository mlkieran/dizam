# dizam

A single-header x86 / x86-64 instruction decoder **and** encoder for C and C++.
No C runtime, no STL, no allocation, no `#include`.

> **Status: specification.** `dizam.h` has not been written yet. This file is the
> contract the implementation is being built to, and [PLAN.md](PLAN.md) is how it
> gets built. The API below is the intended shape; PLAN.md schedules a second
> ergonomics review before implementation, and names and signatures may change
> until that review is done. Every speed and size figure is a **target or
> estimate**; nothing has been measured. The build audit (section 12) and the
> smoketest (section 15) are described in the present tense; neither exists yet.
> **Scope of the first release:** the decoder (length, decode, operands, text)
> and the smoketest. The encoder, emitter and relocation helpers (sections 8 to
> 10) are deferred: they are declared in the header but not implemented.

```c
#define DZ_IMPLEMENTATION
#include "dizam.h"

int n = dz_len(ptr, avail, DZ_64);        /* 48 8B 44 24 08  ->  5 */
```

## Contents

1. [What it does](#1-what-it-does)
2. [Quick start](#2-quick-start)
3. [Adding it to a project](#3-adding-it-to-a-project)
4. [Modes, flags and return codes](#4-modes-flags-and-return-codes)
5. [Decoding](#5-decoding)
6. [Operands and instruction detail](#6-operands-and-instruction-detail)
7. [Formatting text](#7-formatting-text)
8. [Encoding one instruction](#8-encoding-one-instruction)
9. [The emitter: labels and jumps](#9-the-emitter-labels-and-jumps)
10. [Relocating and patching code](#10-relocating-and-patching-code)
11. [AVX-512 and APX](#11-avx-512-and-apx)
12. [Freestanding use](#12-freestanding-use)
13. [Configuration macros](#13-configuration-macros)
14. [Instruction coverage](#14-instruction-coverage)
15. [The smoketest](#15-the-smoketest)
16. [Size and speed targets](#16-size-and-speed-targets)
17. [Coming from HDE32 / HDE64](#17-coming-from-hde32--hde64)
18. [Gotchas](#18-gotchas)
19. [Licence](#19-licence)

---

## 1. What it does

| | |
|---|---|
| **Length** | `dz_len()` returns the length of the instruction at a pointer. It has no output structure and writes nothing to caller memory. |
| **Decode** | `dz_decode()` fills a 48-byte `struct dz_insn`: prefixes, opcode, ModRM/SIB, displacement, immediate, register numbers, operand/address size, mnemonic id. |
| **Detail** | `dz_ops()` gives typed operands. `dz_detail()` gives registers read and written, flag effects, ISA set, privilege level. `dz_target()` gives branch targets and RIP-relative addresses. |
| **Format** | `dz_format()` writes NASM-compatible Intel syntax into a caller buffer. |
| **Encode** | `dz_enc()` assembles one instruction from a mnemonic and operands and picks the shortest form. |
| **Emit** | `struct dz_asm` adds labels, forward jumps, alignment and branch shrinking over a caller buffer. |
| **Relocate** | `dz_reloc()` copies whole instructions to a new address and fixes relative branches and RIP-relative operands. |

Design constraints:

- **One file.** `dizam.h`, stb style.
- **Freestanding.** No libc call and no compiler helper call (`memset`, `memcpy`,
  `__chkstk`, `_alldiv`, `_fltused`, the `/GS` cookie). Usable in kernel
  drivers, UEFI, bare metal and position-independent blobs.
- **Complete.** Every instruction in Intel XED `v2026.11.29`: legacy, x87, MMX,
  SSE through SSE4.2, VEX (AVX, AVX2, FMA, BMI), EVEX (all AVX-512, AVX10.1,
  AVX10.2), APX (REX2, extended EVEX, NDD, NF, CCMP, PUSH2), AMX, CET, VMX,
  SGX, TDX. AMD-only instructions (XOP, 3DNow!, SSE4a, FMA4, TBM, SVM) are
  included by default and removable. "Every" means every pattern line of that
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

**Encode one instruction**

```c
dz_u8 buf[DZ_MAX_LEN];
int n = dz_enc(buf, sizeof(buf), DZ_64, DZ_MN_ADD, DZ_RAX, DZ_RCX);
/* n = 3, buf = 48 01 C8 */
```

**Emit a small function with a label**

```c
struct dz_asm a;
struct dz_label lbl[4];
struct dz_fixup fix[4];
dz_u8 code[64];
int done, size;

dz_asm_init(&a, DZ_64, code, sizeof(code));
dz_asm_labels(&a, lbl, 4, fix, 4);
done = dz_new_label(&a);
dz_emit(&a, DZ_MN_TEST, DZ_EAX, DZ_EAX);     /* 85 C0             */
dz_emit(&a, DZ_MN_JZ, dz_lbl(done));         /* 0F 84 02 00 00 00 */
dz_emit(&a, DZ_MN_INC, DZ_EAX);              /* FF C0             */
dz_bind(&a, done);
dz_emit(&a, DZ_MN_RET);                      /* C3                */
size = dz_asm_end(&a);                       /* 11, or the first error */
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
  runtime-call generation.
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
size is always enough for one encoded instruction. `DZ_MAX_OPS` is 5.
`DZ_FMT_MAX` is 192. `DZ_NAME_MAX` is 24.

## 4. Modes, flags and return codes

### Mode word

Every decode and encode call takes a `mode`: one machine mode, optionally OR-ed
with behaviour flags.

| Mode | Meaning |
|---|---|
| `DZ_16` | 16-bit code segment |
| `DZ_32` | 32-bit protected mode |
| `DZ_64` | 64-bit long mode |

| Flag | Effect |
|---|---|
| `DZ_F_AMD` | Model AMD where the vendors differ: `66` before a near branch in 64-bit mode gives a 16-bit displacement, and `0F FF` (UD0) has no ModRM byte (per AMD's manual; not yet cross-checked, see PLAN.md section 13). Default is Intel behaviour. |
| `DZ_F_STRICT` | Reject everything real hardware would fault on (`#UD`): illegal `LOCK`, reserved VEX/EVEX bits, bad mask or broadcast use, forbidden prefixes. |
| `DZ_F_LAX` | `dz_decode` returns the length even when no instruction matches, with `mnem = DZ_MN_INVALID`. Useful when only the length matters. |
| `DZ_F_NO_APX` | Treat `D5` (REX2), EVEX map 4, the EVEX forms of promoted VEX instructions and the EVEX bits that select `r16`..`r31` as invalid. |
| `DZ_F_MPX` | Decode `0F 1A`/`0F 1B` as MPX `BNDxx` and `F2` as the `BND` prefix. Off by default. |
| `DZ_F_NO_CET` | Decode the CET instructions as the hint NOPs they overlay. |
| `DZ_F_NO_HINTS` | Decode all of `0F 0D` and `0F 18`..`0F 1F` as hint NOPs. |
| `DZ_F_NO_ABM` | `F3 0F B8/BC/BD` are not `POPCNT`/`TZCNT`/`LZCNT`. |
| `DZ_F_DOC_ONLY` | Reject undocumented opcodes and aliases (`82 /r`, `D6`, shift `/6`, `F6 /1`, `F7 /1`). |
| `DZ_F_KNC` | Treat prefix `62` with `U = 0` as Xeon Phi MVEX. Needs `DZ_CFG_KNC`. |
| `DZ_F_TRACK` | Emitter only: record every position-dependent field so `dz_asm_relax` can run. |

The three validation levels:

| Level | Accepts |
|---|---|
| `DZ_F_LAX` | Anything with a well-formed structure |
| default | Anything that matches a known instruction form |
| `DZ_F_STRICT` | Only what a CPU would execute without `#UD` |

### Return codes

Every `int` function except `dz_mnem_find` returns a negative `DZ_E_*` code on
failure. **Test with
`< 0`, never `<= 0`.** On success:

| Functions | Return |
|---|---|
| `dz_len`, `dz_decode`, `dz_enc`, `dz_enc_at`, `dz_enc_ops`, `dz_enc_form`, `dz_emit`, `dz_emit_ops`, `dz_emit_form`, `dz_reloc`, `dz_jmp_to` | a byte count above zero |
| `dz_asm_end` | the total bytes emitted, which can be 0 |
| `dz_db`, `dz_align`, `dz_nop` | the bytes written, which can be 0 |
| `dz_asm_relax` | the bytes saved, which can be 0 |
| `dz_bind`, `dz_selftest` | 0 |
| `dz_retarget` | the instruction's length |
| `dz_new_label` | a label id, 0 or above |
| `dz_find_form` | a form id, always above zero |
| `dz_mnem_find` | a `DZ_MN_*` id, or `DZ_MN_INVALID` (0) when the name is unknown; never negative |
| `dz_ops` | the instruction's operand count, even when `max_ops` is smaller |
| `dz_format`, `dz_mnem_name`, `dz_reg_name` | the length the full text needs |

The error codes:

| Code | Value | Meaning |
|---|---|---|
| `DZ_E_TRUNC` | -1 | The buffer ended inside the instruction. Supply more bytes. |
| `DZ_E_INVALID` | -2 | Not a valid instruction. `insn->err` says why. |
| `DZ_E_LONG` | -3 | Longer than 15 bytes. |
| `DZ_E_NOFORM` | -4 | No encoding matches this mnemonic and these operands. |
| `DZ_E_RANGE` | -5 | An immediate, displacement or branch distance does not fit. |
| `DZ_E_OPERAND` | -6 | Illegal operand combination. |
| `DZ_E_BUF` | -7 | Output buffer too small. |
| `DZ_E_LABEL` | -8 | Label table full, bad label id, or a label never bound. |
| `DZ_E_FIXUP` | -9 | Fixup table full or not supplied. |
| `DZ_E_ARG` | -10 | Bad argument. |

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
	dz_u16 form;       /* encoding form id (see section 8)                  */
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
dz_u32 dz_mods(const struct dz_insn *insn);     /* described in section 8 */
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
| `DZ_FMT_ATT` | AT&T syntax. Needs `DZ_CFG_ATT`. |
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

The formatter uses no `printf`, no varargs and no division.

## 8. Encoding one instruction

```c
int dz_enc(void *dst, dz_usize cap, dz_u32 mode, mnemonic, operands...);
int dz_enc_at(void *dst, dz_usize cap, dz_u32 mode, dz_u64 addr, mnemonic, operands...);
```

`dz_enc` is a macro taking a mnemonic and zero to five operands. It writes
exactly the returned number of bytes into `dst` and nothing beyond them. The
shortest valid encoding is chosen.

```c
dz_u8 b[DZ_MAX_LEN];
int n;

n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD, DZ_RAX, DZ_RCX);
/* 48 01 C8 */
n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD, DZ_RAX, dz_imm(1));
/* 48 83 C0 01 */
n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_MOV, DZ_RAX, dz_ptr(8, DZ_RSP, 8));
/* 48 8B 44 24 08 */
n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_XADD | DZ_LOCK, dz_ptr(8, DZ_RDI, 0), DZ_RCX);
/* F0 48 0F C1 0F */
n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_RET);
/* C3 */
```

`dz_enc_at` additionally takes the address the instruction will run at, which
is needed for branches and RIP-relative operands that name an absolute target:

```c
n = dz_enc_at(b, sizeof(b), DZ_64, 0x1000, DZ_MN_JMP, dz_to(0x1000));
/* EB FE */
n = dz_enc_at(b, sizeof(b), DZ_64, 0x1000, DZ_MN_JMP | DZ_LONG, dz_to(0x1000));
/* E9 FB FF FF FF */
n = dz_enc_at(b, sizeof(b), DZ_64, 0x1000, DZ_MN_MOV, DZ_RAX, dz_mem_rip(8, 0x1017));
/* 48 8B 05 10 00 00 00 */
```

### Operands

| Constructor | Meaning |
|---|---|
| `DZ_RAX`, `DZ_EAX`, `DZ_AL`, `DZ_XMM0`, `DZ_ZMM31`, `DZ_K1`, `DZ_R16`, ... | A register. Same spelling as the `DZ_R_*` id without `_R_`. |
| `DZ_NONE` | No register (a missing base or index) |
| `dz_reg(id)` | A register from a `DZ_R_*` id held in a variable |
| `dz_imm(v)` | An immediate |
| `dz_ptr(size, base, disp)` | Memory `[base + disp]`, `size` bytes wide |
| `dz_mem(size, base, index, scale, disp)` | Memory `[base + index*scale + disp]`. `scale` is 1, 2, 4 or 8. |
| `dz_mem_rip(size, addr)` | RIP-relative memory naming an absolute address |
| `dz_to(addr)` | A branch target address |
| `dz_far(sel, off)` | A far pointer |
| `dz_seg(mem, seg)` | Add a segment override: `dz_seg(dz_ptr(8, DZ_RAX, 0), DZ_GS)` |
| `dz_bcst(mem)` | EVEX embedded broadcast; the memory size is the element size |
| `dz_a32(mem)` | Address-size override |
| `dz_lbl(label)`, `dz_mem_lbl(size, label)` | A label as branch target or RIP-relative memory. Emitter only. |

```c
struct dz_op dz_reg(dz_u32 id);                   /* id is a DZ_R_* value */
struct dz_op dz_imm(dz_i64 v);
struct dz_op dz_ptr(dz_u32 size, struct dz_op base, dz_i32 disp);
struct dz_op dz_mem(dz_u32 size, struct dz_op base, struct dz_op index,
                    dz_u32 scale, dz_i32 disp);
struct dz_op dz_mem_rip(dz_u32 size, dz_u64 addr);
struct dz_op dz_to(dz_u64 addr);
struct dz_op dz_far(dz_u32 sel, dz_u32 off);
struct dz_op dz_seg(struct dz_op mem, struct dz_op seg);
struct dz_op dz_bcst(struct dz_op mem);
struct dz_op dz_a32(struct dz_op mem);
struct dz_op dz_lbl(int label);
struct dz_op dz_mem_lbl(dz_u32 size, int label);
```

Every constructor yields a `struct dz_op` by value, so operands can be stored
in variables and arrays and passed to `dz_enc_ops`. `DZ_RAX` is shorthand for
`dz_reg(DZ_R_RAX)` and `DZ_NONE` for `dz_reg(DZ_R_NONE)`. `base`, `index` and
`seg` take operands, not `DZ_R_*` ids: for a register held in a variable write
`dz_ptr(8, dz_reg(id), 0)`.

**Memory size** is in bytes: 1, 2, 4, 6, 8, 10, 16, 32, 64, or 0 for an
operand with no selectable size (`lea`, `lgdt`, `fxsave`, ...). It decides the
operand size when no register does. Far-pointer memory (`jmp` / `call` far,
`lss`, `lfs`, `lgs`) is 4 (m16:16), 6 (m16:32) or 10 (m16:64). Passing size 0
with an immediate (`add [rax], 1` with no width) is `DZ_E_OPERAND`, never a
guess.

**Operand size** comes from the operands: `DZ_EAX` gives a 32-bit `add`,
`DZ_RAX` a 64-bit one.

**Immediates.** `dz_imm(v)` takes a 64-bit value. For an operand of width
w < 64 it is accepted when it fits in w bits as either a signed or an unsigned
number, and is then treated as its w-bit pattern: `dz_imm(-1)` and
`dz_imm(0xFFFFFFFF)` name the same 32-bit value, and `add eax, 0xFFFFFFFF` is
`83 C0 FF`. For a 64-bit operand with a 32-bit immediate field it must fit as
a signed 32-bit value (`and rax, 0xFFFFFFFF` is `DZ_E_RANGE`); only
`mov r64, imm` takes any 64-bit value. Branch distances and displacements are
always signed.

**RIP-relative memory in a `struct dz_op`** is a `DZ_OP_MEM` with base
`DZ_R_RIP` and `val` = the address it names; the encoder computes the
displacement from `addr`. This is the same convention `dz_ops` reports, so a
decoded operand list can be passed straight back.

### Mnemonics

`DZ_MN_*` ids are Intel XED's instruction-class names with three adjustments:

1. `_NEAR` is dropped: `DZ_MN_RET`, `DZ_MN_CALL`. The far forms keep XED's
   suffix: `DZ_MN_RET_FAR`, `DZ_MN_CALL_FAR`, `DZ_MN_JMP_FAR`.
2. XED's `*_LOCK` and `REP_*` / `REPE_*` / `REPNE_*` classes have no id of
   their own: use the base mnemonic with `DZ_LOCK`, `DZ_REP` or `DZ_REPNE`.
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
unknown. When two ids print the same text it returns the lower id.

### Modifiers

OR these into the mnemonic argument:

| Modifier | Effect |
|---|---|
| `DZ_LOCK` | `LOCK` prefix |
| `DZ_REP` | `F3`: `REP`, `REPE`, `XRELEASE` |
| `DZ_REPNE` | `F2`: `REPNE`, `XACQUIRE`, `BND` |
| `DZ_NOTRACK` | CET `notrack` prefix (`3E`) on an indirect `jmp` / `call` |
| `DZ_HINT_T`, `DZ_HINT_NT` | Branch-hint prefixes `3E` (taken) / `2E` (not taken) on `jcc` |
| `DZ_SHORT` | Force the short form: rel8, disp8, imm8 |
| `DZ_LONG` | Force the long form: rel32, disp32, full immediate |
| `DZ_VEX3` | Keep the 3-byte VEX prefix |
| `DZ_EVEX` | Force EVEX where VEX or REX2 would also work |
| `DZ_MASK(k)` | AVX-512 opmask `{k1}`..`{k7}` |
| `DZ_ZERO` | AVX-512 zeroing `{z}` |
| `DZ_SAE` | Suppress all exceptions `{sae}` |
| `DZ_ER_RN`, `DZ_ER_RD`, `DZ_ER_RU`, `DZ_ER_RZ` | Embedded rounding |
| `DZ_NF` | APX no-flags |
| `DZ_ZU` | APX zero-upper (`SETcc`, `IMUL` with immediate) |
| `DZ_DFV(v)` | APX `CCMP`/`CTEST` default flags: OF = 8, SF = 4, ZF = 2, CF = 1 |

`DZ_LONG` matters when an instruction will be patched later: it keeps the
length fixed regardless of the value.

### How the shortest form is chosen

- Sign-extended 8-bit immediates over full-width ones (`83 /0 ib` over `81 /0 id`).
- Short accumulator and opcode-embedded-register forms where they exist.
- `rel8` over `rel32` when the target is in range.
- 8-bit displacements, including EVEX compressed `disp8*N`.
- 2-byte VEX over 3-byte VEX; VEX over EVEX when no EVEX-only feature is used.
- For APX registers `r16`..`r31`: REX2 when that is enough, EVEX otherwise.
- `mov r64, imm` uses the 5-byte zero-extending form, then the 7-byte
  sign-extending form, then the 10-byte form.

When two forms are equally short, the `r/m, reg` opcode is used
(`add rax, rcx` is `48 01 C8`, not `48 03 C1`).

Rejected with `DZ_E_OPERAND`: `AH`/`CH`/`DH`/`BH` together with a REX prefix,
`RSP` as an index register, and memory of unknown size with an immediate.

### Exact forms

Each encoding of each instruction has a form id (the sixteen condition-code
variants of one instruction, such as `jz` / `jnz`, share one). `dz_decode`
reports it in `insn->form`, and the encoder can be driven by it directly, with
no searching:

```c
int dz_enc_ops(void *dst, dz_usize cap, dz_u32 mode, dz_u64 addr, dz_u32 mn,
               const struct dz_op *ops, dz_u32 nops);
int dz_find_form(dz_u32 mode, dz_u32 mn, const struct dz_op *ops, dz_u32 nops);
int dz_enc_form(void *dst, dz_usize cap, dz_u32 mode, dz_u64 addr, dz_u32 form,
                dz_u32 mn, const struct dz_op *ops, dz_u32 nops);
dz_u32 dz_mods(const struct dz_insn *insn);
```

- `dz_enc_ops` is the function behind the `dz_enc` macro, taking an operand
  array. `mn` is the mnemonic OR-ed with modifiers.
- `dz_find_form` resolves a mnemonic and operand list to a form id once. A code
  generator can cache the id and call `dz_enc_form` in its hot loop. It returns
  `DZ_E_NOFORM` or `DZ_E_OPERAND` on failure.
- `dz_enc_form` encodes exactly that form. `mn` is the same word `dz_enc`
  takes. A form shared by the sixteen condition codes takes the condition from
  it. A mnemonic that does not belong to the form is `DZ_E_ARG`.
- `dz_mods` returns `insn->mnem` OR-ed with the modifier bits of a decoded
  instruction (lock, rep, notrack and branch hints, mask, zeroing, rounding,
  NF, ...): the mnemonic word the encoder takes.

Re-encoding a decoded instruction:

```c
struct dz_insn insn;
struct dz_op op[DZ_MAX_OPS];
dz_u8 out[DZ_MAX_LEN];
int nops, n;

dz_decode(&insn, src, avail, DZ_64);
nops = dz_ops(&insn, op, DZ_MAX_OPS);
n = dz_enc_form(out, sizeof(out), DZ_64, 0, insn.form, dz_mods(&insn), op, nops);
```

### NOP fill

```c
int dz_nop(void *dst, dz_usize n, dz_u32 mode);
```

Fills `n` bytes with the recommended multi-byte NOPs (up to 9 bytes each).
Returns `n`; `n` = 0 is allowed, writes nothing and returns 0.

## 9. The emitter: labels and jumps

`struct dz_asm` writes a sequence of instructions into a caller buffer and
resolves labels. All storage belongs to the caller.

```c
void   dz_asm_init(struct dz_asm *a, dz_u32 mode, void *buf, dz_u32 cap);
void   dz_asm_labels(struct dz_asm *a, struct dz_label *lbl, dz_u32 nlbl,
                     struct dz_fixup *fix, dz_u32 nfix);
void   dz_asm_org(struct dz_asm *a, dz_u64 addr);
int    dz_new_label(struct dz_asm *a);
int    dz_bind(struct dz_asm *a, int label);
int    dz_emit(struct dz_asm *a, mnemonic, operands...);
int    dz_emit_ops(struct dz_asm *a, dz_u32 mn, const struct dz_op *ops, dz_u32 nops);
int    dz_emit_form(struct dz_asm *a, dz_u32 form, dz_u32 mn,
                    const struct dz_op *ops, dz_u32 nops);
int    dz_align(struct dz_asm *a, dz_u32 align);
int    dz_db(struct dz_asm *a, const void *data, dz_u32 n);
dz_u32 dz_asm_pos(const struct dz_asm *a);
dz_i64 dz_label_off(const struct dz_asm *a, int label);
int    dz_asm_relax(struct dz_asm *a);
int    dz_asm_end(struct dz_asm *a);
```

| Function | Purpose |
|---|---|
| `dz_asm_init` | Start emitting into `buf`. The emitter addresses at most 4 GB, so `cap` and offsets are `dz_u32`. |
| `dz_asm_labels` | Supply label and fixup storage (8 bytes per entry each). Optional if no labels are used. `nlbl` and `nfix` are at most 65,535; a larger value sets the sticky error `DZ_E_ARG`. |
| `dz_asm_org` | Set the address the first byte will run at. Needed for `dz_to` and `dz_mem_rip`. Default 0. |
| `dz_new_label` | Create a label; returns its id. |
| `dz_bind` | Place a label at the current position. Returns 0. |
| `dz_emit` | Encode one instruction. Same arguments as `dz_enc` after the mode. Returns the bytes appended. |
| `dz_emit_ops` | The function behind the `dz_emit` macro, taking an operand array. |
| `dz_emit_form` | Emit one exact form (see section 8). |
| `dz_align` | Pad with NOPs until the address (the `dz_asm_org` address plus the offset) is a multiple of `align` bytes. `align` must be a power of two, else `DZ_E_ARG`. |
| `dz_db` | Append raw bytes. |
| `dz_asm_pos` | Bytes emitted so far. |
| `dz_label_off` | Offset of a bound label from `buf`; `DZ_E_LABEL` if unbound or invalid. Offsets change when `dz_asm_relax` runs. |
| `dz_asm_relax` | Shrink branches that turned out to be in rel8 range. Needs `DZ_F_TRACK`. Returns the bytes saved. |
| `dz_asm_end` | Finish. Returns the total size, or the first error. |

```c
struct dz_asm {             /* 64 bytes on 64-bit hosts */
	dz_u8  *buf;            /* output buffer                              */
	struct dz_label *lbl;   /* label table, or null                       */
	struct dz_fixup *fix;   /* fixup table, or null                       */
	dz_u64 org;             /* address of buf[0]                          */
	dz_u32 cap;             /* size of buf                                */
	dz_u32 pos;             /* bytes emitted so far                       */
	dz_u32 mode;            /* DZ_16/32/64 | DZ_F_*                       */
	dz_i32 err;             /* 0, or the first DZ_E_* error (sticky)      */
	dz_u32 err_pos;         /* value of pos when err was set              */
	dz_u16 nlbl, nfix;      /* table capacities                           */
	dz_u16 lbl_used;        /* labels handed out                          */
	dz_u16 fix_free;        /* head of the free fixup list                */
	dz_u32 rsvd;
};
```

Callers may read `pos`, `err` and `err_pos`. Everything else, and the contents
of `struct dz_label` and `struct dz_fixup`, is private to the emitter.

**The emitter owns its whole buffer.** Everything from the current position to
`buf + cap` is scratch space. For speed `dz_emit` may overwrite up to 23 bytes
beyond the instruction it writes, but never past `buf + cap` and never bytes
already emitted. Do not let `cap` cover bytes that must be preserved. To write
an instruction over existing code without touching its neighbours, use
`dz_enc_at`, which writes only the bytes it returns.

Label references are rel8, rel32 and RIP-relative only. Emitting a label's
address as data (jump tables, pointer tables) is an open decision in PLAN.md.

### Errors are sticky

After the first failure every later call is a no-op that returns the same
error, so a sequence can be emitted without checking each call:

```c
dz_emit(&a, ...);
dz_emit(&a, ...);
n = dz_asm_end(&a);
if (n < 0)
	report(n, a.err_pos);     /* err_pos = offset where it went wrong */
```

`dz_asm_end` also fails with `DZ_E_LABEL` if a label was used but never bound.

### Jump sizes

- A jump to a label that is **already bound** (a backward jump) gets the
  shortest form automatically.
- A jump to a label **not yet bound** (a forward jump) gets a 32-bit
  displacement, because the distance is unknown.
- `DZ_SHORT` forces an 8-bit displacement on a forward jump. If the label turns
  out to be out of range, `dz_bind` fails with `DZ_E_RANGE`.

```c
int top = dz_new_label(&a);

dz_bind(&a, top);
dz_emit(&a, DZ_MN_DEC, DZ_ECX);              /* FF C9 */
dz_emit(&a, DZ_MN_JNZ, dz_lbl(top));         /* 75 FC */
dz_emit(&a, DZ_MN_RET);                      /* C3    */
```

The quick-start example with `DZ_MN_JZ | DZ_SHORT` becomes
`85 C0 74 02 FF C0 C3`, 7 bytes instead of 11.

### Fixup storage

A fixup slot is used while a forward reference is waiting for its label, and
is recycled when the label is bound. `nfix` only needs to cover the forward
references open at the same time, not the total.

With `DZ_F_TRACK` every position-dependent field keeps its slot for the life
of the emitter, so `nfix` must cover all of them. Fixups are chained with
16-bit indices, which caps one emitter at 65,535 tracked branches, RIP-relative
references and alignment points; the next one fails with `DZ_E_FIXUP`.

### Shrinking branches

```c
dz_asm_init(&a, DZ_64 | DZ_F_TRACK, code, sizeof(code));
...
dz_asm_relax(&a);
n = dz_asm_end(&a);
```

`dz_asm_relax` converts forward `rel32` branches to `rel8` where they fit and
compacts the buffer in place. It only ever shrinks code. Without `DZ_F_TRACK`
it returns `DZ_E_ARG`.

Alignment is kept: under `DZ_F_TRACK` each `dz_align` uses one fixup slot and
its padding is recomputed. A branch that jumps across an alignment point is
made `rel8` only if it fits with `align - 1` bytes to spare.

### RIP-relative data

```c
int tbl = dz_new_label(&a);

dz_emit(&a, DZ_MN_LEA, DZ_RAX, dz_mem_lbl(0, tbl));
dz_emit(&a, DZ_MN_RET);
dz_align(&a, 8);
dz_bind(&a, tbl);
dz_db(&a, data, sizeof(data));
```

## 10. Relocating and patching code

For detours, trampolines and binary instrumentation, where existing
instructions must be moved and still behave the same.

```c
int dz_reloc(void *dst, dz_usize cap, dz_u64 dst_addr,
             const void *src, dz_usize avail, dz_u64 src_addr,
             dz_u32 mode, dz_u32 min_bytes, dz_u32 *src_used);
int dz_jmp_to(void *dst, dz_usize cap, dz_u32 mode, dz_u64 addr, dz_u64 target);
int dz_retarget(void *code, dz_usize avail, dz_u32 mode, dz_u64 addr, dz_u64 target);
```

**`dz_reloc`** copies whole instructions from `src` until at least `min_bytes`
source bytes are covered, rewriting each so it works at `dst_addr`. It returns
the number of bytes written and stores the number of source bytes consumed in
`*src_used`.

| Source instruction | Rewritten as |
|---|---|
| `jmp`/`call`/`jcc` rel32 | Same instruction, new displacement |
| `jmp`/`jcc` rel8 | Widened to rel32 |
| `loop`, `loope`, `loopne`, `jrcxz` | The same test jumping over a short `jmp`, then `jmp rel32`. A `67` prefix is kept on the test. |
| RIP-relative memory operand | Same instruction, new displacement |
| `xbegin` | Same instruction, new displacement; `DZ_E_RANGE` if the abort target is out of range |
| Branch target more than 2 GB away (64-bit) | `jmp`/`call` through an inline 8-byte address |
| RIP-relative data more than 2 GB away | Fails with `DZ_E_RANGE` |
| `jmp`/`jcc` with a 16-bit operand size outside 16-bit mode (`66` prefix) | rel32 to the 16-bit-truncated target |
| `call` with a 16-bit operand size outside 16-bit mode | Fails with `DZ_E_RANGE`: the 2-byte return address cannot hold the new location |
| `jmpabs`, far `jmp`/`call`, everything without a relative operand | Copied unchanged |

In `DZ_16` the near displacement is 16 bits: rel8 branches are widened to
rel16 and the `loop` sequence uses `jmp rel16`.

- The output can be longer than the input. `cap` should allow for 19 bytes per
  relocated branch (14 for a far `jmp`, 16 for a far `jcc` or `call`, 18 for a
  far `loop`/`jrcxz`, 19 when that one carries a `67` prefix). Every other instruction keeps its length.
- If a source instruction does not decode, `dz_reloc` returns that error and
  `*src_used` holds the bytes consumed before it.
- A branch whose target lies inside the copied range is pointed at the copy.
- `dz_reloc` does not stop at `ret` or `jmp`. If the function is shorter than
  `min_bytes` it copies what follows, so check the function size first.

**`dz_jmp_to`** writes the shortest jump from `addr` to `target`: 2 bytes
(rel8), 5 bytes (rel32), or 14 bytes (`jmp [rip+0]` followed by the 8-byte
address) in 64-bit mode when the target is out of rel32 range.

**`dz_retarget`** rewrites the branch displacement or RIP-relative
displacement of the instruction at `code` in place so it points at `target`.
It never changes the instruction's length. It returns that length, or
`DZ_E_RANGE` if the new target does not fit.

### Example: build a trampoline

```c
/* Moves the first instructions of fn (at least 5 bytes) to tramp, appends a
 * jump back, then overwrites the start of fn with a jump to hook_addr.
 * fn_avail is the number of readable bytes at fn.  Returns the trampoline
 * size, or a negative error. */
int make_tramp(dz_u8 *fn, dz_usize fn_avail, dz_u8 *tramp, dz_usize tramp_cap,
               dz_u64 hook_addr)
{
	dz_u64 fn_addr = (dz_u64)(dz_usize)fn;
	dz_u64 tr_addr = (dz_u64)(dz_usize)tramp;
	dz_u32 used;
	int n, m, k;

	n = dz_reloc(tramp, tramp_cap, tr_addr, fn, fn_avail, fn_addr, DZ_64, 5, &used);
	if (n < 0)
		return n;
	m = dz_jmp_to(tramp + n, tramp_cap - n, DZ_64, tr_addr + n, fn_addr + used);
	if (m < 0)
		return m;
	k = dz_enc_at(fn, used, DZ_64, fn_addr, DZ_MN_JMP | DZ_LONG, dz_to(hook_addr));
	if (k < 0)
		return k;                    /* DZ_E_RANGE: more than 2 GB away */
	dz_nop(fn + k, used - k, DZ_64);
	return n + m;
}
```

dizam only produces the bytes. Making the target memory writable, stopping
other threads from running the code while it changes, and flushing the
instruction cache are the caller's job.

## 11. AVX-512 and APX

Mask, zeroing, broadcast and rounding are modifiers and operand wrappers, not
extra operands:

```c
dz_u8 b[DZ_MAX_LEN];

dz_enc(b, sizeof(b), DZ_64, DZ_MN_VADDPS, DZ_ZMM0, DZ_ZMM0, DZ_ZMM1);
/* vaddps zmm0, zmm0, zmm1                    62 F1 7C 48 58 C1 */

dz_enc(b, sizeof(b), DZ_64, DZ_MN_VADDPS | DZ_MASK(1) | DZ_ZERO, DZ_ZMM0, DZ_ZMM0, DZ_ZMM1);
/* vaddps zmm0{k1}{z}, zmm0, zmm1             62 F1 7C C9 58 C1 */

dz_enc(b, sizeof(b), DZ_64, DZ_MN_VADDPS, DZ_ZMM0, DZ_ZMM1, dz_bcst(dz_ptr(4, DZ_RAX, 0)));
/* vaddps zmm0, zmm1, [rax]{1to16}            62 F1 74 58 58 00 */

dz_enc(b, sizeof(b), DZ_64, DZ_MN_VADDPD | DZ_ER_RN, DZ_ZMM1, DZ_ZMM2, DZ_ZMM3);
/* vaddpd zmm1, zmm2, zmm3, {rn-sae}          62 F1 ED 18 58 CB */
```

APX adds registers `r16`..`r31`, three-operand forms of legacy instructions
(new data destination, NDD), flag suppression (NF) and conditional compares:

```c
dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD, DZ_R16, DZ_RCX);
/* add r16, rcx                 REX2          D5 18 01 C8 */

dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD, DZ_RAX, DZ_RBX, DZ_RCX);
/* add rax, rbx, rcx            NDD           62 F4 FC 18 01 CB */

dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD | DZ_NF, DZ_RAX, DZ_RBX, DZ_RCX);
/* {nf} add rax, rbx, rcx       NDD + NF      62 F4 FC 1C 01 CB */

dz_enc(b, sizeof(b), DZ_64, DZ_MN_CCMPB | DZ_DFV(8), DZ_RAX, DZ_RBX);
/* ccmpb {dfv=of} rax, rbx                    62 F4 C4 02 39 D8 */
```

Other assemblers may pick a different but equivalent opcode for the same
instruction. NASM, for example, encodes `add rax, rbx, rcx` as
`62 F4 FC 18 03 D9`. Both decode to the same instruction.

When decoding, the same information is in `struct dz_insn`:

```c
if ((insn.enc >> 4) == DZ_ENC_EVEX) {
	mask    = DZ_X_MASK(&insn);     /* 0 = no mask */
	zeroing = DZ_X_Z(&insn);
	bits    = DZ_VL(&insn);         /* 128, 256, 512 */
}
```

`dz_ops` returns the NDD destination as the first operand, so a three-operand
`add` decodes to three operands.

## 12. Freestanding use

The header is written so that the compiler has nothing to call:

- No `#include`, no libc function, no floating point.
- No structure is zeroed or copied as a whole inside the library, so no
  `memset`/`memcpy` call is generated. The one exception is the 16-byte
  `struct dz_op` values that the `dz_enc` / `dz_emit` macros and the operand
  constructors pass by value; compilers copy those inline, and the audit checks
  it. Those macros also put a small operand array in the calling function, so a
  caller compiled with a stack protector (`/GS`, `-fstack-protector-strong`)
  gets a cookie check there. Code that must not depend on that can call `dz_enc_ops` / `dz_enc_form`
  with an operand array it fills field by field.
- No 64-bit division, multiply or variable 64-bit shift on 32-bit hosts, so
  those builds need no `_alldiv`/`__udivdi3`-style helper.
- No stack frame above 256 bytes, no recursion, no `alloca`: no stack probe.
- No `switch`, so no jump table and no relocation for one.
- All tables are plain integers with no pointers: zero relocations.
- No function pointers, no mutable globals, no init function.

This is checked, not assumed. The build audit compiles the header for every
supported target and optimisation level and fails on any undefined symbol,
any relocation in the tables, or any indirect jump. See PLAN.md, section 9.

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
`DZ_TABLE_BASE`, `DZ_PORTABLE_LOADS` and `DZ_ASSERT` matter only in the
implementation file.

| Macro | Effect |
|---|---|
| `DZ_IMPLEMENTATION` | Emit the code and tables in this translation unit |
| `DZ_STATIC` | Make every function `static` |
| `DZ_API` | Override the linkage of public functions (default `extern`) |
| `DZ_FN_ATTR` | Extra attributes on every implementation function (not on the inline operand constructors and `dz_enc` / `dz_emit` wrappers) |
| `DZ_TABLE_ATTR` | Section or alignment attribute for the table object |
| `DZ_TABLE_BASE` | Expression giving the table address at run time |
| `DZ_USE_STDINT` | Take integer types from `<stdint.h>` / `<stddef.h>` |
| `DZ_PORTABLE_LOADS` | Byte-wise loads and stores |
| `DZ_ASSERT(x)` | Debug assertion hook |

Dropping parts to save space:

| Macro | Removes |
|---|---|
| `DZ_LEN_ONLY` | Everything except `dz_len` |
| `DZ_NO_DETAIL` | The operand-detail tables, and with them `dz_ops`, `dz_detail`, the formatter and the encoder |
| `DZ_NO_FORMAT` | The formatter and name tables |
| `DZ_NO_ENCODER` | The encoder, emitter and relocation helpers |
| `DZ_NO_DECODER` | `dz_len`, `dz_decode`, `dz_ops`, `dz_detail`, `dz_target`, `dz_mods`, the formatter, `dz_reloc` and `dz_retarget` (encoder-only build; the operand-detail tables stay) |
| `DZ_NO_VEX` | VEX instruction rows |
| `DZ_NO_EVEX` | EVEX instruction rows |
| `DZ_NO_AMD` | AMD-only instruction rows |

With `DZ_NO_VEX`, `DZ_NO_EVEX` or `DZ_NO_AMD`, `dz_len` is unaffected.
`dz_decode` treats the removed instructions like any unknown opcode:
`DZ_E_INVALID` with `insn->len` set, `mnem = DZ_MN_INVALID` and
`err = DZ_ERR_UD_OPCODE` (or the length under `DZ_F_LAX`). The encoder returns
`DZ_E_NOFORM` for them.

Optional extras:

| Macro | Adds |
|---|---|
| `DZ_CFG_ATT` | AT&T syntax in the formatter |
| `DZ_CFG_NAME_LOOKUP` | `dz_mnem_find` |
| `DZ_CFG_SELFTEST` | `int dz_selftest(void)`: checks structure layouts, the load/store macros on this host and a table checksum. Returns 0, or a negative `DZ_E_*` code. |
| `DZ_CFG_KNC` | Xeon Phi (Knights Corner) MVEX instructions |
| `DZ_CFG_DRAFT` | Draft-stage extensions (AVX10.3, ACE v2) |

`DZ_LEN_ONLY`, `DZ_NO_*` and `DZ_CFG_*` are compile-time switches. Run-time behaviour is
always a `DZ_F_*` flag in the mode word.

A smaller header for one instruction-set subset (no x87, no AVX-512, ...) is
produced by regenerating the tables, not by a macro. See PLAN.md, section 6.

### Smallest build

```c
#define DZ_IMPLEMENTATION
#define DZ_STATIC
#define DZ_LEN_ONLY             /* dz_len and about 2 KB of tables (estimate) */
#include "dizam.h"
```

## 14. Instruction coverage

The tables are generated from Intel XED, pinned at `v2026.11.29`, plus small
overlays. The version is available at run time and compile time:

```c
dz_u32 v = dz_version();                 /* DZ_VERSION: major << 16 | minor << 8 | patch */
/* string macros: DZ_DB_XED_TAG, DZ_DB_SDM_REV, DZ_DB_APX_REV, DZ_DB_AVX10_REV */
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
| Undocumented aliases | Decoded, never emitted | `DZ_F_DOC_ONLY` |
| AMD-only instructions | Included | `DZ_NO_AMD` |
| Knights Corner, draft extensions | Excluded | `DZ_CFG_KNC`, `DZ_CFG_DRAFT` |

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

`dz_smoke.c` is one file that exercises every public function. It needs only
`<stdio.h>`.

```
gcc      -O2 -o dz_smoke     dz_smoke.c
clang    -O2 -o dz_smoke.exe dz_smoke.c
clang-cl /O2 dz_smoke.c /Fe:dz_smoke.exe
```

```
dz_smoke              run everything
dz_smoke -q           quick: sample the big enumerations 1 in 16
dz_smoke -g dec.evex  run one group
dz_smoke -v           print every failure, not just the first five
dz_smoke -m           print the configuration it was built with
```

The smoketest tests the configuration it is built with. To cover the other
code paths, build and run it again with `-m32`, with `-DDZ_PORTABLE_LOADS`, as
C++ (`g++ -x c++ dz_smoke.c`), and with
`-DDZ_CFG_ATT -DDZ_CFG_NAME_LOOKUP -DDZ_CFG_KNC`. With `-DDZ_LEN_ONLY` or a
`DZ_NO_*` macro, groups whose API is compiled out print `[SKIP]` and do not
count as failures. Under `DZ_NO_VEX`, `DZ_NO_EVEX` or `DZ_NO_AMD` the vectors
for the removed rows are compiled out of every group, and a `dec.*` group left
with no vectors prints `[SKIP]`.

Output is one line per group, and the exit code is 0 only when every group
passes (1 on any failure, 2 on a usage error):

```
[PASS] dec.evex              1234/1234
[FAIL] edge                    57/58
  #41 mode=64 bytes=66e800000000 want len=6 got len=4
dizam smoke: 34/35 groups passed
```

| Group | What it checks |
|---|---|
| `api` | Structure sizes, field offsets, constant values, `dz_version`, `dz_selftest` when built in |
| `len.16`, `len.32`, `len.64` | `dz_len` on every test vector |
| `dec.*` | Length and mnemonic, one group per encoding space (`map0`, `0f`, `0f38`, `0f3a`, `x87`, `3dnow`, `vex`, `evex`, `evex4`, `rex2`, `xop`, `amx`, `sys`; `knc` only with `DZ_CFG_KNC`) |
| `ops` | `dz_ops`: kind, size, access and register ids for every vector |
| `detail` | `dz_detail`: register masks, flag sets, ISA, category, CPL for every vector |
| `target` | `dz_target` for rel8/rel16/rel32, RIP-relative, moffs and JMPABS, including address wrap in 16- and 32-bit mode |
| `flags` | One accepted and one rejected vector for each `DZ_F_*` decode flag |
| `edge` | The known hard cases, in both vendor settings |
| `tier` | `dz_len` and `dz_decode` always agree |
| `init` | Decode into a structure pre-filled with `0x00` and with `0xFF`: all 48 bytes match |
| `cover` | Every instruction form is hit by at least one test |
| `misc` | `dz_nop` for n = 0..32 in each mode decodes back to NOPs only; `dz_mnem_find(dz_mnem_name(id))` returns `id`, or the lower id that prints the same text; every register id has a distinct `dz_reg_name`; `dz_find_form` + `dz_enc_form` equals `dz_enc_ops`; `dz_mods` round-trip |
| `enc` | Encode vectors, including shortest-form choices and immediate range rules |
| `rt.rows` | For every form: build operands, encode, decode, compare |
| `rt.enum` | Enumerate the opcode space; whatever decodes must re-encode and decode back the same, never longer |
| `trunc` | Every shortened copy of every valid vector returns `DZ_E_TRUNC`; a shortened error vector returns `DZ_E_TRUNC` or its original error; bytes after the instruction never change the result |
| `rand` | Random bytes: tiers agree; the result never depends on bytes outside the window |
| `fmt`, `fmt.cap` | Formatted text; every buffer size from 0 to full |
| `asm` | Labels both ways, `DZ_SHORT` failure, table exhaustion, sticky errors, align, relax, `dz_emit_ops`, `dz_emit_form`, `dz_asm_pos`, `dz_label_off` |
| `reloc` | Every rewrite case of `dz_reloc`, `dz_retarget`, `dz_jmp_to` |

That is 35 groups in a default build; `dec.knc` is the 36th.

The default build shows that results do not depend on bytes outside the
window, not that no load touches them. Built with `-DDZ_SMOKE_GUARD` (which
adds `mmap` / `VirtualAlloc`) every input is also placed flush against an
inaccessible page, so any over-read faults. The fuzzing harness in PLAN.md
checks the same thing with AddressSanitizer.

The expected values are not written by hand and are not produced by dizam
itself. Each byte vector is assembled by NASM, Clang and GNU as, disassembled
by GNU objdump and llvm-objdump, and accepted only when at least two
independent tool lineages (NASM, LLVM, binutils) agree. Operand and detail
expectations come from the XED database through a separate reference decoder.

## 16. Size and speed targets

**Nothing here is measured.** These are the design targets and the reasoning
behind them; the benchmark in PLAN.md decides whether they hold.

Structure sizes follow exactly from the layouts:

| Structure | Bytes |
|---|---|
| `struct dz_insn` | 48 |
| `struct dz_op` | 16 |
| `struct dz_info` | 48 |
| `struct dz_label`, `struct dz_fixup` | 8 each |
| `struct dz_asm` | 64 (64-bit hosts) |

Table sizes are estimates until the generator runs on the real database:

| Build | Tables (estimate) |
|---|---|
| `DZ_LEN_ONLY` | about 2 KB |
| Length + decode | about 45 KB |
| + operand detail | about 85 KB |
| Everything (formatter, encoder) | about 137 KB |

These sizes are selected by the `DZ_LEN_ONLY` / `DZ_NO_*` macros, not by which
functions you call. All tables are one object, so the linker cannot drop the
parts a program does not use: a default build carries the full table even if
only `dz_len` is called.

Speed targets, in CPU cycles per instruction with warm caches:

| Call | Target |
|---|---|
| `dz_len`, linear sweep | 20 or less |
| `dz_decode` | 35 on common opcodes, 50 mixed |
| `dz_ops` | 30 or less on top of decode |
| `dz_format` | 200 or less |
| `dz_enc_form` / `dz_enc` | 40 / 80 or less |

For scale, the fastest published full decoders run at roughly 10 ns per
instruction on current desktop CPUs. No published timing for HDE64 was found,
so whether `dz_len` beats it is something only the benchmark can answer.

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
thing and needs no structure.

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
| `F_ERROR_LOCK`, `F_ERROR_OPERAND` | reported only with `DZ_F_STRICT` (`DZ_ERR_PFX_LOCK`, `DZ_ERR_MODRM`) |

What changes in behaviour, compared with the classic 2009 HDE64:

- **HDE always returns a length, even with `F_ERROR` set.** `dz_decode` and
  `dz_len` return a negative code instead, so `p += hde64_disasm(p, &hs)` must
  not be ported literally: check for `< 0` first. On `DZ_E_INVALID`, `insn.len`
  holds the length when the structure is known (0 otherwise). `DZ_F_LAX` makes
  `dz_decode` return that length directly, but `DZ_E_TRUNC` and `DZ_E_LONG` are
  still negative. Step as in the loop of section 5.
- HDE reports an illegal `LOCK` by default. dizam does so only with
  `DZ_F_STRICT`.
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
- **Form ids are per build.** `insn.form` and the result of `dz_find_form` are
  only meaningful for the exact `dizam.h` and configuration they came from.
  Never store them in a file.
- **`DZ_OP_REL` and RIP-relative `val` values from `dz_ops` are relative to
  address 0.** Use `dz_target` for a real address, or add the instruction
  address yourself.
- **`dz_enc` assumes address 0.** For a branch or RIP-relative operand that
  names a real address, use `dz_enc_at`.
- **The emitter scribbles ahead.** Unlike `dz_enc`, `dz_emit` may overwrite up
  to 23 bytes after the instruction, inside `buf + cap` (section 9).
- **Register numbers versus register ids.** `insn.reg` and `insn.rm` are plain
  numbers (0..31) whose class depends on the instruction. `struct dz_op.reg` is
  a full id with a class. Use `dz_ops` when the class matters.
- **Byte registers.** Numbers 4..7 mean `SPL BPL SIL DIL` when a REX, REX2 or
  EVEX prefix is present and `AH CH DH BH` otherwise. `dz_ops` resolves this.
- **16-bit mode** models a 16-bit code segment. Real-mode and virtual-8086
  restrictions are not enforced.
- **`DZ_F_STRICT` follows documentation**, not silicon. For APX and AVX10.2 no
  CPU is available to check against.
- **`/JMC` on MSVC** must be turned off for the implementation file in
  freestanding builds.

## 19. Licence

Not yet decided; see the open decisions in PLAN.md.

The instruction tables are generated from Intel XED's data files, which are
Apache-2.0. Whatever licence dizam takes, the header will carry the Apache-2.0
text and a "derived from Intel XED, modified" notice. That combines cleanly
with MIT, BSD or Zlib. It may not be compatible with GPLv2-only projects such
as Linux kernel modules; get advice before relying on that combination.
