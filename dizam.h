/*
 * dizam.h - x86 / x86-64 instruction decoder and encoder, single header.
 *
 * STATUS: declarations only.  The public API below is complete and compiles
 * as C99 and C++11, but no decoder, encoder or table exists yet: every DZ_API
 * function is declared and not defined.  See README.md for the contract and
 * PLAN.md for the build order.
 *
 *   #define DZ_IMPLEMENTATION      in exactly one translation unit
 *   #include "dizam.h"
 *
 * No #include, no libc, no allocation.
 */
#ifndef DIZAM_H
#define DIZAM_H

/* ------------------------------------------------------------------ config */

#ifdef DZ_STATIC
#define DZ_API static
#endif
#ifndef DZ_API
#define DZ_API extern
#endif

#if defined(__cplusplus)
#define DZ_INLINE static inline
#elif defined(_MSC_VER) && !defined(__clang__)
#define DZ_INLINE static __inline
#else
#define DZ_INLINE static inline
#endif

/* constructors and by-value wrappers: always inlined, never DZ__FN (PLAN 9) */
#if defined(_MSC_VER) && !defined(__clang__)
#define DZ__AINLINE static __forceinline
#elif defined(__GNUC__) || defined(__clang__)
#define DZ__AINLINE static inline __attribute__((always_inline, unused))
#else
#define DZ__AINLINE DZ_INLINE
#endif

/*
 * DZ__FN goes on every implementation function definition (PLAN 9).  It stops
 * the compiler turning loops into memset/memcpy calls and adding a stack
 * cookie.  DZ_FN_ATTR lets the user append more (notrace, noinstr).
 */
#ifndef DZ_FN_ATTR
#define DZ_FN_ATTR
#endif
#if defined(__clang__)
#define DZ__FN __attribute__((no_builtin, no_stack_protector)) DZ_FN_ATTR
#elif defined(_MSC_VER)
#define DZ__FN __declspec(safebuffers) DZ_FN_ATTR
#elif defined(__GNUC__)
#define DZ__FN __attribute__((optimize("no-tree-loop-distribute-patterns"), \
                              no_stack_protector)) DZ_FN_ATTR
#else
#define DZ__FN DZ_FN_ATTR
#endif

/* make a value opaque to the optimiser; costs nothing at run time */
#if defined(__GNUC__) || defined(__clang__)
#define DZ__OPAQUE(v) __asm__("" : "+r"(v))
#else
#define DZ__OPAQUE(v) ((void)(v))
#endif

#ifdef __has_attribute
#if __has_attribute(uninitialized)
#define DZ__UNINIT __attribute__((uninitialized))
#endif
#endif
#ifndef DZ__UNINIT
#define DZ__UNINIT
#endif

/* ------------------------------------------------------------------- types */

#ifdef DZ_USE_STDINT
#include <stdint.h>
#include <stddef.h>
typedef uint8_t  dz_u8;
typedef uint16_t dz_u16;
typedef uint32_t dz_u32;
typedef int32_t  dz_i32;
typedef uint64_t dz_u64;
typedef int64_t  dz_i64;
typedef size_t   dz_usize;
#else
typedef unsigned char  dz_u8;
typedef unsigned short dz_u16;
typedef unsigned int   dz_u32;
typedef signed int     dz_i32;
#if defined(__UINT64_TYPE__)
typedef __UINT64_TYPE__ dz_u64;
typedef __INT64_TYPE__  dz_i64;
#elif defined(_MSC_VER)
typedef unsigned __int64 dz_u64;
typedef signed __int64   dz_i64;
#else
typedef unsigned long long dz_u64;
typedef signed long long   dz_i64;
#endif
#if defined(__SIZE_TYPE__)
typedef __SIZE_TYPE__ dz_usize;
#elif defined(_WIN64)
typedef dz_u64 dz_usize;
#else
typedef dz_u32 dz_usize;
#endif
#endif

#define DZ__CHK(name, cond) typedef char dz__chk_##name[(cond) ? 1 : -1]
DZ__CHK(u8,    sizeof(dz_u8)  == 1);
DZ__CHK(u16,   sizeof(dz_u16) == 2);
DZ__CHK(u32,   sizeof(dz_u32) == 4);
DZ__CHK(u64,   sizeof(dz_u64) == 8);
DZ__CHK(usize, sizeof(dz_usize) == sizeof(void *));

#define DZ_VERSION  0x000100u   /* major << 16 | minor << 8 | patch */
#define DZ_MAX_LEN  15
#define DZ_MAX_OPS  5
#define DZ_FMT_MAX  192
#define DZ_NAME_MAX 24

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------------------------------------------------- structs */

struct dz_insn {            /* 48 bytes */
	dz_u8  len;
	dz_u8  opc_off;
	dz_u8  modrm_off;
	dz_u8  disp_off;
	dz_u8  imm_off;
	dz_u8  disp_sz;
	dz_u8  imm_sz;
	dz_u8  enc;
	dz_u16 mnem;
	dz_u16 form;
	dz_u8  opcode;
	dz_u8  modrm;
	dz_u8  sib;
	dz_u8  szs;
	dz_u32 ext;
	dz_u16 pfx;
	dz_u8  seg;
	dz_u8  flags;
	dz_u8  reg;
	dz_u8  rm;
	dz_u8  base;
	dz_u8  index;
	dz_u8  scale;
	dz_u8  vvvv;
	dz_u8  err;
	dz_u8  imm_cls;
	dz_i64 disp;
	dz_i64 imm;
};

struct dz_op {              /* 16 bytes */
	dz_u8  kind;
	dz_u8  size;
	dz_u8  acc;
	dz_u8  attr;
	dz_u16 reg;
	dz_u16 index;
	dz_i64 val;
};

struct dz_info {            /* 48 bytes */
	dz_u32 gpr_rd, gpr_wr;
	dz_u32 vec_rd, vec_wr;
	dz_u32 fl_test;
	dz_u32 fl_mod;
	dz_u32 fl_set, fl_clr;
	dz_u32 fl_undef;
	dz_u16 isa;
	dz_u8  cat;
	dz_u8  cpl;
	dz_u8  k_rd, k_wr;
	dz_u8  x87;
	dz_u8  misc;
	dz_u16 pfx_ok;
	dz_u16 rsvd;
};

struct dz_label { dz_u32 off; dz_u16 head; dz_u16 rsvd; };
struct dz_fixup { dz_u32 off; dz_u16 next; dz_u8 sz; dz_u8 tail; };

struct dz_asm {             /* 64 bytes on 64-bit hosts */
	dz_u8  *buf;
	struct dz_label *lbl;
	struct dz_fixup *fix;
	dz_u64 org;
	dz_u32 cap;
	dz_u32 pos;
	dz_u32 mode;
	dz_i32 err;
	dz_u32 err_pos;
	dz_u16 nlbl, nfix;
	dz_u16 lbl_used;
	dz_u16 fix_free;
	dz_u32 rsvd;
};

DZ__CHK(insn,  sizeof(struct dz_insn)  == 48);
DZ__CHK(op,    sizeof(struct dz_op)    == 16);
DZ__CHK(info,  sizeof(struct dz_info)  == 48);
DZ__CHK(label, sizeof(struct dz_label) == 8);
DZ__CHK(fixup, sizeof(struct dz_fixup) == 8);
DZ__CHK(asm64, sizeof(void *) != 8 || sizeof(struct dz_asm) == 64);

/* ------------------------------------------------------------- mode, flags */

#define DZ_16 0u
#define DZ_32 1u
#define DZ_64 2u

#define DZ_F_AMD      0x00100u
#define DZ_F_STRICT   0x00200u
#define DZ_F_LAX      0x00400u
#define DZ_F_KNC      0x00800u
#define DZ_F_MPX      0x01000u
#define DZ_F_NO_APX   0x02000u
#define DZ_F_NO_CET   0x04000u
#define DZ_F_NO_HINTS 0x08000u
#define DZ_F_NO_ABM   0x10000u
#define DZ_F_DOC_ONLY 0x20000u
#define DZ_F_TRACK    0x40000u

/* return codes: negative on failure */
#define DZ_E_TRUNC   (-1)
#define DZ_E_INVALID (-2)
#define DZ_E_LONG    (-3)
#define DZ_E_NOFORM  (-4)
#define DZ_E_RANGE   (-5)
#define DZ_E_OPERAND (-6)
#define DZ_E_BUF     (-7)
#define DZ_E_LABEL   (-8)
#define DZ_E_FIXUP   (-9)
#define DZ_E_ARG     (-10)

/* insn.err: a different number space from DZ_E_* */
enum {
	DZ_ERR_NONE, DZ_ERR_TRUNC, DZ_ERR_LONG, DZ_ERR_UD_OPCODE, DZ_ERR_UD_MODE,
	DZ_ERR_UD_FILTER, DZ_ERR_UD_FEATURE, DZ_ERR_PFX_LOCK, DZ_ERR_PFX_MAND,
	DZ_ERR_PFX_REX2, DZ_ERR_VEX_RSVD, DZ_ERR_EVEX_MASK, DZ_ERR_EVEX_BCST,
	DZ_ERR_REG, DZ_ERR_MODRM, DZ_ERR_APX
};

/* insn.flags */
#define DZ_IF_MODRM  0x01
#define DZ_IF_SIB    0x02
#define DZ_IF_MEM    0x04
#define DZ_IF_RIPREL 0x08
#define DZ_IF_REL    0x10
#define DZ_IF_VSIB   0x20
#define DZ_IF_BCST   0x40

/* insn.pfx */
#define DZ_PFX_66   0x0001
#define DZ_PFX_67   0x0002
#define DZ_PFX_LOCK 0x0004
#define DZ_PFX_F3   0x0008
#define DZ_PFX_F2   0x0010
#define DZ_PFX_SEG  0x00e0  /* field at bits 7:5: 0 none, 1..6 = ES CS SS DS FS GS */
#define DZ_PFX_REX  0x0100
#define DZ_PFX_REX2 0x0200
#define DZ_PFX_VEX  0x0400
#define DZ_PFX_EVEX 0x0800
#define DZ_PFX_XOP  0x1000
#define DZ_PFX_2E   0x2000
#define DZ_PFX_3E   0x4000

/* insn.enc >> 4 */
#define DZ_ENC_LEGACY 0
#define DZ_ENC_VEX    1
#define DZ_ENC_EVEX   2
#define DZ_ENC_XOP    3

/* insn.imm_cls */
enum {
	DZ_IC_NONE, DZ_IC_IB, DZ_IC_IW, DZ_IC_IZ, DZ_IC_IV, DZ_IC_ENTER, DZ_IC_FAR,
	DZ_IC_MOFFS, DZ_IC_REL8, DZ_IC_RELZ, DZ_IC_IB_IB, DZ_IC_ABS64, DZ_IC_ID
};

/* accessors */
#define DZ_OSZ(i)    (8u << ((i)->szs & 3))
#define DZ_ASZ(i)    (8u << (((i)->szs >> 2) & 3))
#define DZ_VL(i)     (128u << (((i)->szs >> 4) & 3))
#define DZ_X_W(i)    (((i)->ext >> 23) & 1)
#define DZ_X_PP(i)   (((i)->ext >> 16) & 3)
#define DZ_X_MASK(i) (((i)->ext >> 24) & 7)
#define DZ_X_Z(i)    ((i)->ext >> 31)
#define DZ_X_B(i)    (((i)->ext >> 28) & 1)
#define DZ_X_LL(i)   (((i)->ext >> 29) & 3)
#define DZ_X_NF(i)   (((i)->ext >> 26) & 1)
#define DZ_X_SCC(i)  ((((i)->ext >> 24) & 15) ^ 8)      /* stored with bit 3 inverted */
#define DZ_X_DFV(i)  ((~(i)->ext >> 19) & 15)           /* stored inverted */

/* ---------------------------------------------------------------- operands */

enum {
	DZ_OP_NONE, DZ_OP_REG, DZ_OP_MEM, DZ_OP_IMM, DZ_OP_REL, DZ_OP_FAR,
	DZ_OP_LBL, DZ_OP_MEMLBL         /* last two: emitter input only */
};

#define DZ_ACC_R  1
#define DZ_ACC_W  2
#define DZ_ACC_RW 3
#define DZ_ACC_CR 4
#define DZ_ACC_CW 8

#define DZ_OA_SCALE 0x03
#define DZ_OA_SEG   0x1c
#define DZ_OA_BCST  0x20
#define DZ_OA_A32   0x40

/* dz_info.misc */
#define DZ_MISC_MEM_RD 0x01
#define DZ_MISC_MEM_WR 0x02
#define DZ_MISC_PUSH   0x04
#define DZ_MISC_POP    0x08
#define DZ_MISC_PRIV   0x10
#define DZ_MISC_SERIAL 0x20

/* dz_info.fl_*: real RFLAGS bit positions */
#define DZ_FL_CF 0x0001u
#define DZ_FL_PF 0x0004u
#define DZ_FL_AF 0x0010u
#define DZ_FL_ZF 0x0040u
#define DZ_FL_SF 0x0080u
#define DZ_FL_TF 0x0100u
#define DZ_FL_IF 0x0200u
#define DZ_FL_DF 0x0400u
#define DZ_FL_OF 0x0800u

/* register classes; a register id is class << 8 | number */
enum {
	DZ_RC_NONE, DZ_RC_GPR8, DZ_RC_GPR8H, DZ_RC_GPR16, DZ_RC_GPR32, DZ_RC_GPR64,
	DZ_RC_SEG, DZ_RC_XMM, DZ_RC_YMM, DZ_RC_ZMM, DZ_RC_MM, DZ_RC_K, DZ_RC_ST,
	DZ_RC_TMM, DZ_RC_CR, DZ_RC_DR, DZ_RC_BND, DZ_RC_IP
};
#define DZ_R_NONE 0

/* modifiers, OR-ed into the mnemonic argument (mnemonic is bits 0..11) */
#define DZ_LOCK    0x00001000u
#define DZ_REP     0x00002000u
#define DZ_REPNE   0x00004000u
#define DZ_SHORT   0x00008000u
#define DZ_LONG    0x00010000u
#define DZ_NF      0x00020000u
#define DZ_ZU      0x00040000u
#define DZ_VEX3    0x00080000u
#define DZ_EVEX    0x00100000u
#define DZ_MASK(k) ((dz_u32)(k) << 21)
#define DZ_ZERO    0x01000000u
#define DZ_DFV(v)  ((dz_u32)(v) << 21)  /* shares bits with DZ_MASK + DZ_ZERO (PLAN 8.1) */
#define DZ_SAE     0x02000000u
#define DZ_ER_RN   0x08000000u
#define DZ_ER_RD   0x0a000000u
#define DZ_ER_RU   0x0c000000u
#define DZ_ER_RZ   0x0e000000u
#define DZ_HINT_NT 0x10000000u          /* 2E */
#define DZ_HINT_T  0x20000000u          /* 3E */
#define DZ_NOTRACK 0x20000000u          /* 3E */

/* formatter */
#define DZ_FMT_INTEL   0u
#define DZ_FMT_ATT     1u
#define DZ_FMT_UPPER   2u
#define DZ_FMT_RELADDR 4u
#define DZ_FMT_SIZES   8u

/* DZ_IDS_BEGIN: generated by tools/dz_ids.py, do not edit */
/* registers: id = class << 8 | number */
#define DZ_R_AL     0x0100
#define DZ_R_CL     0x0101
#define DZ_R_DL     0x0102
#define DZ_R_BL     0x0103
#define DZ_R_SPL    0x0104
#define DZ_R_BPL    0x0105
#define DZ_R_SIL    0x0106
#define DZ_R_DIL    0x0107
#define DZ_R_R8B    0x0108
#define DZ_R_R9B    0x0109
#define DZ_R_R10B   0x010a
#define DZ_R_R11B   0x010b
#define DZ_R_R12B   0x010c
#define DZ_R_R13B   0x010d
#define DZ_R_R14B   0x010e
#define DZ_R_R15B   0x010f
#define DZ_R_R16B   0x0110
#define DZ_R_R17B   0x0111
#define DZ_R_R18B   0x0112
#define DZ_R_R19B   0x0113
#define DZ_R_R20B   0x0114
#define DZ_R_R21B   0x0115
#define DZ_R_R22B   0x0116
#define DZ_R_R23B   0x0117
#define DZ_R_R24B   0x0118
#define DZ_R_R25B   0x0119
#define DZ_R_R26B   0x011a
#define DZ_R_R27B   0x011b
#define DZ_R_R28B   0x011c
#define DZ_R_R29B   0x011d
#define DZ_R_R30B   0x011e
#define DZ_R_R31B   0x011f
#define DZ_R_AH     0x0204
#define DZ_R_CH     0x0205
#define DZ_R_DH     0x0206
#define DZ_R_BH     0x0207
#define DZ_R_AX     0x0300
#define DZ_R_CX     0x0301
#define DZ_R_DX     0x0302
#define DZ_R_BX     0x0303
#define DZ_R_SP     0x0304
#define DZ_R_BP     0x0305
#define DZ_R_SI     0x0306
#define DZ_R_DI     0x0307
#define DZ_R_R8W    0x0308
#define DZ_R_R9W    0x0309
#define DZ_R_R10W   0x030a
#define DZ_R_R11W   0x030b
#define DZ_R_R12W   0x030c
#define DZ_R_R13W   0x030d
#define DZ_R_R14W   0x030e
#define DZ_R_R15W   0x030f
#define DZ_R_R16W   0x0310
#define DZ_R_R17W   0x0311
#define DZ_R_R18W   0x0312
#define DZ_R_R19W   0x0313
#define DZ_R_R20W   0x0314
#define DZ_R_R21W   0x0315
#define DZ_R_R22W   0x0316
#define DZ_R_R23W   0x0317
#define DZ_R_R24W   0x0318
#define DZ_R_R25W   0x0319
#define DZ_R_R26W   0x031a
#define DZ_R_R27W   0x031b
#define DZ_R_R28W   0x031c
#define DZ_R_R29W   0x031d
#define DZ_R_R30W   0x031e
#define DZ_R_R31W   0x031f
#define DZ_R_EAX    0x0400
#define DZ_R_ECX    0x0401
#define DZ_R_EDX    0x0402
#define DZ_R_EBX    0x0403
#define DZ_R_ESP    0x0404
#define DZ_R_EBP    0x0405
#define DZ_R_ESI    0x0406
#define DZ_R_EDI    0x0407
#define DZ_R_R8D    0x0408
#define DZ_R_R9D    0x0409
#define DZ_R_R10D   0x040a
#define DZ_R_R11D   0x040b
#define DZ_R_R12D   0x040c
#define DZ_R_R13D   0x040d
#define DZ_R_R14D   0x040e
#define DZ_R_R15D   0x040f
#define DZ_R_R16D   0x0410
#define DZ_R_R17D   0x0411
#define DZ_R_R18D   0x0412
#define DZ_R_R19D   0x0413
#define DZ_R_R20D   0x0414
#define DZ_R_R21D   0x0415
#define DZ_R_R22D   0x0416
#define DZ_R_R23D   0x0417
#define DZ_R_R24D   0x0418
#define DZ_R_R25D   0x0419
#define DZ_R_R26D   0x041a
#define DZ_R_R27D   0x041b
#define DZ_R_R28D   0x041c
#define DZ_R_R29D   0x041d
#define DZ_R_R30D   0x041e
#define DZ_R_R31D   0x041f
#define DZ_R_RAX    0x0500
#define DZ_R_RCX    0x0501
#define DZ_R_RDX    0x0502
#define DZ_R_RBX    0x0503
#define DZ_R_RSP    0x0504
#define DZ_R_RBP    0x0505
#define DZ_R_RSI    0x0506
#define DZ_R_RDI    0x0507
#define DZ_R_R8     0x0508
#define DZ_R_R9     0x0509
#define DZ_R_R10    0x050a
#define DZ_R_R11    0x050b
#define DZ_R_R12    0x050c
#define DZ_R_R13    0x050d
#define DZ_R_R14    0x050e
#define DZ_R_R15    0x050f
#define DZ_R_R16    0x0510
#define DZ_R_R17    0x0511
#define DZ_R_R18    0x0512
#define DZ_R_R19    0x0513
#define DZ_R_R20    0x0514
#define DZ_R_R21    0x0515
#define DZ_R_R22    0x0516
#define DZ_R_R23    0x0517
#define DZ_R_R24    0x0518
#define DZ_R_R25    0x0519
#define DZ_R_R26    0x051a
#define DZ_R_R27    0x051b
#define DZ_R_R28    0x051c
#define DZ_R_R29    0x051d
#define DZ_R_R30    0x051e
#define DZ_R_R31    0x051f
#define DZ_R_ES     0x0600
#define DZ_R_CS     0x0601
#define DZ_R_SS     0x0602
#define DZ_R_DS     0x0603
#define DZ_R_FS     0x0604
#define DZ_R_GS     0x0605
#define DZ_R_XMM0   0x0700
#define DZ_R_XMM1   0x0701
#define DZ_R_XMM2   0x0702
#define DZ_R_XMM3   0x0703
#define DZ_R_XMM4   0x0704
#define DZ_R_XMM5   0x0705
#define DZ_R_XMM6   0x0706
#define DZ_R_XMM7   0x0707
#define DZ_R_XMM8   0x0708
#define DZ_R_XMM9   0x0709
#define DZ_R_XMM10  0x070a
#define DZ_R_XMM11  0x070b
#define DZ_R_XMM12  0x070c
#define DZ_R_XMM13  0x070d
#define DZ_R_XMM14  0x070e
#define DZ_R_XMM15  0x070f
#define DZ_R_XMM16  0x0710
#define DZ_R_XMM17  0x0711
#define DZ_R_XMM18  0x0712
#define DZ_R_XMM19  0x0713
#define DZ_R_XMM20  0x0714
#define DZ_R_XMM21  0x0715
#define DZ_R_XMM22  0x0716
#define DZ_R_XMM23  0x0717
#define DZ_R_XMM24  0x0718
#define DZ_R_XMM25  0x0719
#define DZ_R_XMM26  0x071a
#define DZ_R_XMM27  0x071b
#define DZ_R_XMM28  0x071c
#define DZ_R_XMM29  0x071d
#define DZ_R_XMM30  0x071e
#define DZ_R_XMM31  0x071f
#define DZ_R_YMM0   0x0800
#define DZ_R_YMM1   0x0801
#define DZ_R_YMM2   0x0802
#define DZ_R_YMM3   0x0803
#define DZ_R_YMM4   0x0804
#define DZ_R_YMM5   0x0805
#define DZ_R_YMM6   0x0806
#define DZ_R_YMM7   0x0807
#define DZ_R_YMM8   0x0808
#define DZ_R_YMM9   0x0809
#define DZ_R_YMM10  0x080a
#define DZ_R_YMM11  0x080b
#define DZ_R_YMM12  0x080c
#define DZ_R_YMM13  0x080d
#define DZ_R_YMM14  0x080e
#define DZ_R_YMM15  0x080f
#define DZ_R_YMM16  0x0810
#define DZ_R_YMM17  0x0811
#define DZ_R_YMM18  0x0812
#define DZ_R_YMM19  0x0813
#define DZ_R_YMM20  0x0814
#define DZ_R_YMM21  0x0815
#define DZ_R_YMM22  0x0816
#define DZ_R_YMM23  0x0817
#define DZ_R_YMM24  0x0818
#define DZ_R_YMM25  0x0819
#define DZ_R_YMM26  0x081a
#define DZ_R_YMM27  0x081b
#define DZ_R_YMM28  0x081c
#define DZ_R_YMM29  0x081d
#define DZ_R_YMM30  0x081e
#define DZ_R_YMM31  0x081f
#define DZ_R_ZMM0   0x0900
#define DZ_R_ZMM1   0x0901
#define DZ_R_ZMM2   0x0902
#define DZ_R_ZMM3   0x0903
#define DZ_R_ZMM4   0x0904
#define DZ_R_ZMM5   0x0905
#define DZ_R_ZMM6   0x0906
#define DZ_R_ZMM7   0x0907
#define DZ_R_ZMM8   0x0908
#define DZ_R_ZMM9   0x0909
#define DZ_R_ZMM10  0x090a
#define DZ_R_ZMM11  0x090b
#define DZ_R_ZMM12  0x090c
#define DZ_R_ZMM13  0x090d
#define DZ_R_ZMM14  0x090e
#define DZ_R_ZMM15  0x090f
#define DZ_R_ZMM16  0x0910
#define DZ_R_ZMM17  0x0911
#define DZ_R_ZMM18  0x0912
#define DZ_R_ZMM19  0x0913
#define DZ_R_ZMM20  0x0914
#define DZ_R_ZMM21  0x0915
#define DZ_R_ZMM22  0x0916
#define DZ_R_ZMM23  0x0917
#define DZ_R_ZMM24  0x0918
#define DZ_R_ZMM25  0x0919
#define DZ_R_ZMM26  0x091a
#define DZ_R_ZMM27  0x091b
#define DZ_R_ZMM28  0x091c
#define DZ_R_ZMM29  0x091d
#define DZ_R_ZMM30  0x091e
#define DZ_R_ZMM31  0x091f
#define DZ_R_MM0    0x0a00
#define DZ_R_MM1    0x0a01
#define DZ_R_MM2    0x0a02
#define DZ_R_MM3    0x0a03
#define DZ_R_MM4    0x0a04
#define DZ_R_MM5    0x0a05
#define DZ_R_MM6    0x0a06
#define DZ_R_MM7    0x0a07
#define DZ_R_K0     0x0b00
#define DZ_R_K1     0x0b01
#define DZ_R_K2     0x0b02
#define DZ_R_K3     0x0b03
#define DZ_R_K4     0x0b04
#define DZ_R_K5     0x0b05
#define DZ_R_K6     0x0b06
#define DZ_R_K7     0x0b07
#define DZ_R_ST0    0x0c00
#define DZ_R_ST1    0x0c01
#define DZ_R_ST2    0x0c02
#define DZ_R_ST3    0x0c03
#define DZ_R_ST4    0x0c04
#define DZ_R_ST5    0x0c05
#define DZ_R_ST6    0x0c06
#define DZ_R_ST7    0x0c07
#define DZ_R_TMM0   0x0d00
#define DZ_R_TMM1   0x0d01
#define DZ_R_TMM2   0x0d02
#define DZ_R_TMM3   0x0d03
#define DZ_R_TMM4   0x0d04
#define DZ_R_TMM5   0x0d05
#define DZ_R_TMM6   0x0d06
#define DZ_R_TMM7   0x0d07
#define DZ_R_CR0    0x0e00
#define DZ_R_CR1    0x0e01
#define DZ_R_CR2    0x0e02
#define DZ_R_CR3    0x0e03
#define DZ_R_CR4    0x0e04
#define DZ_R_CR5    0x0e05
#define DZ_R_CR6    0x0e06
#define DZ_R_CR7    0x0e07
#define DZ_R_CR8    0x0e08
#define DZ_R_CR9    0x0e09
#define DZ_R_CR10   0x0e0a
#define DZ_R_CR11   0x0e0b
#define DZ_R_CR12   0x0e0c
#define DZ_R_CR13   0x0e0d
#define DZ_R_CR14   0x0e0e
#define DZ_R_CR15   0x0e0f
#define DZ_R_DR0    0x0f00
#define DZ_R_DR1    0x0f01
#define DZ_R_DR2    0x0f02
#define DZ_R_DR3    0x0f03
#define DZ_R_DR4    0x0f04
#define DZ_R_DR5    0x0f05
#define DZ_R_DR6    0x0f06
#define DZ_R_DR7    0x0f07
#define DZ_R_DR8    0x0f08
#define DZ_R_DR9    0x0f09
#define DZ_R_DR10   0x0f0a
#define DZ_R_DR11   0x0f0b
#define DZ_R_DR12   0x0f0c
#define DZ_R_DR13   0x0f0d
#define DZ_R_DR14   0x0f0e
#define DZ_R_DR15   0x0f0f
#define DZ_R_BND0   0x1000
#define DZ_R_BND1   0x1001
#define DZ_R_BND2   0x1002
#define DZ_R_BND3   0x1003
#define DZ_R_RIP    0x1100
#define DZ_R_EIP    0x1101
#define DZ_R_IP     0x1102

/* register operands: same spelling without _R_ */
#define DZ_AL       dz_reg(DZ_R_AL)
#define DZ_CL       dz_reg(DZ_R_CL)
#define DZ_DL       dz_reg(DZ_R_DL)
#define DZ_BL       dz_reg(DZ_R_BL)
#define DZ_SPL      dz_reg(DZ_R_SPL)
#define DZ_BPL      dz_reg(DZ_R_BPL)
#define DZ_SIL      dz_reg(DZ_R_SIL)
#define DZ_DIL      dz_reg(DZ_R_DIL)
#define DZ_R8B      dz_reg(DZ_R_R8B)
#define DZ_R9B      dz_reg(DZ_R_R9B)
#define DZ_R10B     dz_reg(DZ_R_R10B)
#define DZ_R11B     dz_reg(DZ_R_R11B)
#define DZ_R12B     dz_reg(DZ_R_R12B)
#define DZ_R13B     dz_reg(DZ_R_R13B)
#define DZ_R14B     dz_reg(DZ_R_R14B)
#define DZ_R15B     dz_reg(DZ_R_R15B)
#define DZ_R16B     dz_reg(DZ_R_R16B)
#define DZ_R17B     dz_reg(DZ_R_R17B)
#define DZ_R18B     dz_reg(DZ_R_R18B)
#define DZ_R19B     dz_reg(DZ_R_R19B)
#define DZ_R20B     dz_reg(DZ_R_R20B)
#define DZ_R21B     dz_reg(DZ_R_R21B)
#define DZ_R22B     dz_reg(DZ_R_R22B)
#define DZ_R23B     dz_reg(DZ_R_R23B)
#define DZ_R24B     dz_reg(DZ_R_R24B)
#define DZ_R25B     dz_reg(DZ_R_R25B)
#define DZ_R26B     dz_reg(DZ_R_R26B)
#define DZ_R27B     dz_reg(DZ_R_R27B)
#define DZ_R28B     dz_reg(DZ_R_R28B)
#define DZ_R29B     dz_reg(DZ_R_R29B)
#define DZ_R30B     dz_reg(DZ_R_R30B)
#define DZ_R31B     dz_reg(DZ_R_R31B)
#define DZ_AH       dz_reg(DZ_R_AH)
#define DZ_CH       dz_reg(DZ_R_CH)
#define DZ_DH       dz_reg(DZ_R_DH)
#define DZ_BH       dz_reg(DZ_R_BH)
#define DZ_AX       dz_reg(DZ_R_AX)
#define DZ_CX       dz_reg(DZ_R_CX)
#define DZ_DX       dz_reg(DZ_R_DX)
#define DZ_BX       dz_reg(DZ_R_BX)
#define DZ_SP       dz_reg(DZ_R_SP)
#define DZ_BP       dz_reg(DZ_R_BP)
#define DZ_SI       dz_reg(DZ_R_SI)
#define DZ_DI       dz_reg(DZ_R_DI)
#define DZ_R8W      dz_reg(DZ_R_R8W)
#define DZ_R9W      dz_reg(DZ_R_R9W)
#define DZ_R10W     dz_reg(DZ_R_R10W)
#define DZ_R11W     dz_reg(DZ_R_R11W)
#define DZ_R12W     dz_reg(DZ_R_R12W)
#define DZ_R13W     dz_reg(DZ_R_R13W)
#define DZ_R14W     dz_reg(DZ_R_R14W)
#define DZ_R15W     dz_reg(DZ_R_R15W)
#define DZ_R16W     dz_reg(DZ_R_R16W)
#define DZ_R17W     dz_reg(DZ_R_R17W)
#define DZ_R18W     dz_reg(DZ_R_R18W)
#define DZ_R19W     dz_reg(DZ_R_R19W)
#define DZ_R20W     dz_reg(DZ_R_R20W)
#define DZ_R21W     dz_reg(DZ_R_R21W)
#define DZ_R22W     dz_reg(DZ_R_R22W)
#define DZ_R23W     dz_reg(DZ_R_R23W)
#define DZ_R24W     dz_reg(DZ_R_R24W)
#define DZ_R25W     dz_reg(DZ_R_R25W)
#define DZ_R26W     dz_reg(DZ_R_R26W)
#define DZ_R27W     dz_reg(DZ_R_R27W)
#define DZ_R28W     dz_reg(DZ_R_R28W)
#define DZ_R29W     dz_reg(DZ_R_R29W)
#define DZ_R30W     dz_reg(DZ_R_R30W)
#define DZ_R31W     dz_reg(DZ_R_R31W)
#define DZ_EAX      dz_reg(DZ_R_EAX)
#define DZ_ECX      dz_reg(DZ_R_ECX)
#define DZ_EDX      dz_reg(DZ_R_EDX)
#define DZ_EBX      dz_reg(DZ_R_EBX)
#define DZ_ESP      dz_reg(DZ_R_ESP)
#define DZ_EBP      dz_reg(DZ_R_EBP)
#define DZ_ESI      dz_reg(DZ_R_ESI)
#define DZ_EDI      dz_reg(DZ_R_EDI)
#define DZ_R8D      dz_reg(DZ_R_R8D)
#define DZ_R9D      dz_reg(DZ_R_R9D)
#define DZ_R10D     dz_reg(DZ_R_R10D)
#define DZ_R11D     dz_reg(DZ_R_R11D)
#define DZ_R12D     dz_reg(DZ_R_R12D)
#define DZ_R13D     dz_reg(DZ_R_R13D)
#define DZ_R14D     dz_reg(DZ_R_R14D)
#define DZ_R15D     dz_reg(DZ_R_R15D)
#define DZ_R16D     dz_reg(DZ_R_R16D)
#define DZ_R17D     dz_reg(DZ_R_R17D)
#define DZ_R18D     dz_reg(DZ_R_R18D)
#define DZ_R19D     dz_reg(DZ_R_R19D)
#define DZ_R20D     dz_reg(DZ_R_R20D)
#define DZ_R21D     dz_reg(DZ_R_R21D)
#define DZ_R22D     dz_reg(DZ_R_R22D)
#define DZ_R23D     dz_reg(DZ_R_R23D)
#define DZ_R24D     dz_reg(DZ_R_R24D)
#define DZ_R25D     dz_reg(DZ_R_R25D)
#define DZ_R26D     dz_reg(DZ_R_R26D)
#define DZ_R27D     dz_reg(DZ_R_R27D)
#define DZ_R28D     dz_reg(DZ_R_R28D)
#define DZ_R29D     dz_reg(DZ_R_R29D)
#define DZ_R30D     dz_reg(DZ_R_R30D)
#define DZ_R31D     dz_reg(DZ_R_R31D)
#define DZ_RAX      dz_reg(DZ_R_RAX)
#define DZ_RCX      dz_reg(DZ_R_RCX)
#define DZ_RDX      dz_reg(DZ_R_RDX)
#define DZ_RBX      dz_reg(DZ_R_RBX)
#define DZ_RSP      dz_reg(DZ_R_RSP)
#define DZ_RBP      dz_reg(DZ_R_RBP)
#define DZ_RSI      dz_reg(DZ_R_RSI)
#define DZ_RDI      dz_reg(DZ_R_RDI)
#define DZ_R8       dz_reg(DZ_R_R8)
#define DZ_R9       dz_reg(DZ_R_R9)
#define DZ_R10      dz_reg(DZ_R_R10)
#define DZ_R11      dz_reg(DZ_R_R11)
#define DZ_R12      dz_reg(DZ_R_R12)
#define DZ_R13      dz_reg(DZ_R_R13)
#define DZ_R14      dz_reg(DZ_R_R14)
#define DZ_R15      dz_reg(DZ_R_R15)
#define DZ_R16      dz_reg(DZ_R_R16)
#define DZ_R17      dz_reg(DZ_R_R17)
#define DZ_R18      dz_reg(DZ_R_R18)
#define DZ_R19      dz_reg(DZ_R_R19)
#define DZ_R20      dz_reg(DZ_R_R20)
#define DZ_R21      dz_reg(DZ_R_R21)
#define DZ_R22      dz_reg(DZ_R_R22)
#define DZ_R23      dz_reg(DZ_R_R23)
#define DZ_R24      dz_reg(DZ_R_R24)
#define DZ_R25      dz_reg(DZ_R_R25)
#define DZ_R26      dz_reg(DZ_R_R26)
#define DZ_R27      dz_reg(DZ_R_R27)
#define DZ_R28      dz_reg(DZ_R_R28)
#define DZ_R29      dz_reg(DZ_R_R29)
#define DZ_R30      dz_reg(DZ_R_R30)
#define DZ_R31      dz_reg(DZ_R_R31)
#define DZ_ES       dz_reg(DZ_R_ES)
#define DZ_CS       dz_reg(DZ_R_CS)
#define DZ_SS       dz_reg(DZ_R_SS)
#define DZ_DS       dz_reg(DZ_R_DS)
#define DZ_FS       dz_reg(DZ_R_FS)
#define DZ_GS       dz_reg(DZ_R_GS)
#define DZ_XMM0     dz_reg(DZ_R_XMM0)
#define DZ_XMM1     dz_reg(DZ_R_XMM1)
#define DZ_XMM2     dz_reg(DZ_R_XMM2)
#define DZ_XMM3     dz_reg(DZ_R_XMM3)
#define DZ_XMM4     dz_reg(DZ_R_XMM4)
#define DZ_XMM5     dz_reg(DZ_R_XMM5)
#define DZ_XMM6     dz_reg(DZ_R_XMM6)
#define DZ_XMM7     dz_reg(DZ_R_XMM7)
#define DZ_XMM8     dz_reg(DZ_R_XMM8)
#define DZ_XMM9     dz_reg(DZ_R_XMM9)
#define DZ_XMM10    dz_reg(DZ_R_XMM10)
#define DZ_XMM11    dz_reg(DZ_R_XMM11)
#define DZ_XMM12    dz_reg(DZ_R_XMM12)
#define DZ_XMM13    dz_reg(DZ_R_XMM13)
#define DZ_XMM14    dz_reg(DZ_R_XMM14)
#define DZ_XMM15    dz_reg(DZ_R_XMM15)
#define DZ_XMM16    dz_reg(DZ_R_XMM16)
#define DZ_XMM17    dz_reg(DZ_R_XMM17)
#define DZ_XMM18    dz_reg(DZ_R_XMM18)
#define DZ_XMM19    dz_reg(DZ_R_XMM19)
#define DZ_XMM20    dz_reg(DZ_R_XMM20)
#define DZ_XMM21    dz_reg(DZ_R_XMM21)
#define DZ_XMM22    dz_reg(DZ_R_XMM22)
#define DZ_XMM23    dz_reg(DZ_R_XMM23)
#define DZ_XMM24    dz_reg(DZ_R_XMM24)
#define DZ_XMM25    dz_reg(DZ_R_XMM25)
#define DZ_XMM26    dz_reg(DZ_R_XMM26)
#define DZ_XMM27    dz_reg(DZ_R_XMM27)
#define DZ_XMM28    dz_reg(DZ_R_XMM28)
#define DZ_XMM29    dz_reg(DZ_R_XMM29)
#define DZ_XMM30    dz_reg(DZ_R_XMM30)
#define DZ_XMM31    dz_reg(DZ_R_XMM31)
#define DZ_YMM0     dz_reg(DZ_R_YMM0)
#define DZ_YMM1     dz_reg(DZ_R_YMM1)
#define DZ_YMM2     dz_reg(DZ_R_YMM2)
#define DZ_YMM3     dz_reg(DZ_R_YMM3)
#define DZ_YMM4     dz_reg(DZ_R_YMM4)
#define DZ_YMM5     dz_reg(DZ_R_YMM5)
#define DZ_YMM6     dz_reg(DZ_R_YMM6)
#define DZ_YMM7     dz_reg(DZ_R_YMM7)
#define DZ_YMM8     dz_reg(DZ_R_YMM8)
#define DZ_YMM9     dz_reg(DZ_R_YMM9)
#define DZ_YMM10    dz_reg(DZ_R_YMM10)
#define DZ_YMM11    dz_reg(DZ_R_YMM11)
#define DZ_YMM12    dz_reg(DZ_R_YMM12)
#define DZ_YMM13    dz_reg(DZ_R_YMM13)
#define DZ_YMM14    dz_reg(DZ_R_YMM14)
#define DZ_YMM15    dz_reg(DZ_R_YMM15)
#define DZ_YMM16    dz_reg(DZ_R_YMM16)
#define DZ_YMM17    dz_reg(DZ_R_YMM17)
#define DZ_YMM18    dz_reg(DZ_R_YMM18)
#define DZ_YMM19    dz_reg(DZ_R_YMM19)
#define DZ_YMM20    dz_reg(DZ_R_YMM20)
#define DZ_YMM21    dz_reg(DZ_R_YMM21)
#define DZ_YMM22    dz_reg(DZ_R_YMM22)
#define DZ_YMM23    dz_reg(DZ_R_YMM23)
#define DZ_YMM24    dz_reg(DZ_R_YMM24)
#define DZ_YMM25    dz_reg(DZ_R_YMM25)
#define DZ_YMM26    dz_reg(DZ_R_YMM26)
#define DZ_YMM27    dz_reg(DZ_R_YMM27)
#define DZ_YMM28    dz_reg(DZ_R_YMM28)
#define DZ_YMM29    dz_reg(DZ_R_YMM29)
#define DZ_YMM30    dz_reg(DZ_R_YMM30)
#define DZ_YMM31    dz_reg(DZ_R_YMM31)
#define DZ_ZMM0     dz_reg(DZ_R_ZMM0)
#define DZ_ZMM1     dz_reg(DZ_R_ZMM1)
#define DZ_ZMM2     dz_reg(DZ_R_ZMM2)
#define DZ_ZMM3     dz_reg(DZ_R_ZMM3)
#define DZ_ZMM4     dz_reg(DZ_R_ZMM4)
#define DZ_ZMM5     dz_reg(DZ_R_ZMM5)
#define DZ_ZMM6     dz_reg(DZ_R_ZMM6)
#define DZ_ZMM7     dz_reg(DZ_R_ZMM7)
#define DZ_ZMM8     dz_reg(DZ_R_ZMM8)
#define DZ_ZMM9     dz_reg(DZ_R_ZMM9)
#define DZ_ZMM10    dz_reg(DZ_R_ZMM10)
#define DZ_ZMM11    dz_reg(DZ_R_ZMM11)
#define DZ_ZMM12    dz_reg(DZ_R_ZMM12)
#define DZ_ZMM13    dz_reg(DZ_R_ZMM13)
#define DZ_ZMM14    dz_reg(DZ_R_ZMM14)
#define DZ_ZMM15    dz_reg(DZ_R_ZMM15)
#define DZ_ZMM16    dz_reg(DZ_R_ZMM16)
#define DZ_ZMM17    dz_reg(DZ_R_ZMM17)
#define DZ_ZMM18    dz_reg(DZ_R_ZMM18)
#define DZ_ZMM19    dz_reg(DZ_R_ZMM19)
#define DZ_ZMM20    dz_reg(DZ_R_ZMM20)
#define DZ_ZMM21    dz_reg(DZ_R_ZMM21)
#define DZ_ZMM22    dz_reg(DZ_R_ZMM22)
#define DZ_ZMM23    dz_reg(DZ_R_ZMM23)
#define DZ_ZMM24    dz_reg(DZ_R_ZMM24)
#define DZ_ZMM25    dz_reg(DZ_R_ZMM25)
#define DZ_ZMM26    dz_reg(DZ_R_ZMM26)
#define DZ_ZMM27    dz_reg(DZ_R_ZMM27)
#define DZ_ZMM28    dz_reg(DZ_R_ZMM28)
#define DZ_ZMM29    dz_reg(DZ_R_ZMM29)
#define DZ_ZMM30    dz_reg(DZ_R_ZMM30)
#define DZ_ZMM31    dz_reg(DZ_R_ZMM31)
#define DZ_MM0      dz_reg(DZ_R_MM0)
#define DZ_MM1      dz_reg(DZ_R_MM1)
#define DZ_MM2      dz_reg(DZ_R_MM2)
#define DZ_MM3      dz_reg(DZ_R_MM3)
#define DZ_MM4      dz_reg(DZ_R_MM4)
#define DZ_MM5      dz_reg(DZ_R_MM5)
#define DZ_MM6      dz_reg(DZ_R_MM6)
#define DZ_MM7      dz_reg(DZ_R_MM7)
#define DZ_K0       dz_reg(DZ_R_K0)
#define DZ_K1       dz_reg(DZ_R_K1)
#define DZ_K2       dz_reg(DZ_R_K2)
#define DZ_K3       dz_reg(DZ_R_K3)
#define DZ_K4       dz_reg(DZ_R_K4)
#define DZ_K5       dz_reg(DZ_R_K5)
#define DZ_K6       dz_reg(DZ_R_K6)
#define DZ_K7       dz_reg(DZ_R_K7)
#define DZ_ST0      dz_reg(DZ_R_ST0)
#define DZ_ST1      dz_reg(DZ_R_ST1)
#define DZ_ST2      dz_reg(DZ_R_ST2)
#define DZ_ST3      dz_reg(DZ_R_ST3)
#define DZ_ST4      dz_reg(DZ_R_ST4)
#define DZ_ST5      dz_reg(DZ_R_ST5)
#define DZ_ST6      dz_reg(DZ_R_ST6)
#define DZ_ST7      dz_reg(DZ_R_ST7)
#define DZ_TMM0     dz_reg(DZ_R_TMM0)
#define DZ_TMM1     dz_reg(DZ_R_TMM1)
#define DZ_TMM2     dz_reg(DZ_R_TMM2)
#define DZ_TMM3     dz_reg(DZ_R_TMM3)
#define DZ_TMM4     dz_reg(DZ_R_TMM4)
#define DZ_TMM5     dz_reg(DZ_R_TMM5)
#define DZ_TMM6     dz_reg(DZ_R_TMM6)
#define DZ_TMM7     dz_reg(DZ_R_TMM7)
#define DZ_CR0      dz_reg(DZ_R_CR0)
#define DZ_CR1      dz_reg(DZ_R_CR1)
#define DZ_CR2      dz_reg(DZ_R_CR2)
#define DZ_CR3      dz_reg(DZ_R_CR3)
#define DZ_CR4      dz_reg(DZ_R_CR4)
#define DZ_CR5      dz_reg(DZ_R_CR5)
#define DZ_CR6      dz_reg(DZ_R_CR6)
#define DZ_CR7      dz_reg(DZ_R_CR7)
#define DZ_CR8      dz_reg(DZ_R_CR8)
#define DZ_CR9      dz_reg(DZ_R_CR9)
#define DZ_CR10     dz_reg(DZ_R_CR10)
#define DZ_CR11     dz_reg(DZ_R_CR11)
#define DZ_CR12     dz_reg(DZ_R_CR12)
#define DZ_CR13     dz_reg(DZ_R_CR13)
#define DZ_CR14     dz_reg(DZ_R_CR14)
#define DZ_CR15     dz_reg(DZ_R_CR15)
#define DZ_DR0      dz_reg(DZ_R_DR0)
#define DZ_DR1      dz_reg(DZ_R_DR1)
#define DZ_DR2      dz_reg(DZ_R_DR2)
#define DZ_DR3      dz_reg(DZ_R_DR3)
#define DZ_DR4      dz_reg(DZ_R_DR4)
#define DZ_DR5      dz_reg(DZ_R_DR5)
#define DZ_DR6      dz_reg(DZ_R_DR6)
#define DZ_DR7      dz_reg(DZ_R_DR7)
#define DZ_DR8      dz_reg(DZ_R_DR8)
#define DZ_DR9      dz_reg(DZ_R_DR9)
#define DZ_DR10     dz_reg(DZ_R_DR10)
#define DZ_DR11     dz_reg(DZ_R_DR11)
#define DZ_DR12     dz_reg(DZ_R_DR12)
#define DZ_DR13     dz_reg(DZ_R_DR13)
#define DZ_DR14     dz_reg(DZ_R_DR14)
#define DZ_DR15     dz_reg(DZ_R_DR15)
#define DZ_BND0     dz_reg(DZ_R_BND0)
#define DZ_BND1     dz_reg(DZ_R_BND1)
#define DZ_BND2     dz_reg(DZ_R_BND2)
#define DZ_BND3     dz_reg(DZ_R_BND3)
#define DZ_RIP      dz_reg(DZ_R_RIP)
#define DZ_EIP      dz_reg(DZ_R_EIP)
#define DZ_IP       dz_reg(DZ_R_IP)

/* mnemonics: PROVISIONAL ids, alphabetical; 1977 names */
#define DZ_MN_INVALID 0
#define DZ_MN_AAA 1
#define DZ_MN_AAD 2
#define DZ_MN_AADD 3
#define DZ_MN_AAM 4
#define DZ_MN_AAND 5
#define DZ_MN_AAS 6
#define DZ_MN_ADC 7
#define DZ_MN_ADCX 8
#define DZ_MN_ADD 9
#define DZ_MN_ADDPD 10
#define DZ_MN_ADDPS 11
#define DZ_MN_ADDSD 12
#define DZ_MN_ADDSS 13
#define DZ_MN_ADDSUBPD 14
#define DZ_MN_ADDSUBPS 15
#define DZ_MN_ADOX 16
#define DZ_MN_AESDEC 17
#define DZ_MN_AESDEC128KL 18
#define DZ_MN_AESDEC256KL 19
#define DZ_MN_AESDECLAST 20
#define DZ_MN_AESDECWIDE128KL 21
#define DZ_MN_AESDECWIDE256KL 22
#define DZ_MN_AESENC 23
#define DZ_MN_AESENC128KL 24
#define DZ_MN_AESENC256KL 25
#define DZ_MN_AESENCLAST 26
#define DZ_MN_AESENCWIDE128KL 27
#define DZ_MN_AESENCWIDE256KL 28
#define DZ_MN_AESIMC 29
#define DZ_MN_AESKEYGENASSIST 30
#define DZ_MN_AND 31
#define DZ_MN_ANDN 32
#define DZ_MN_ANDNPD 33
#define DZ_MN_ANDNPS 34
#define DZ_MN_ANDPD 35
#define DZ_MN_ANDPS 36
#define DZ_MN_AOR 37
#define DZ_MN_ARPL 38
#define DZ_MN_AXOR 39
#define DZ_MN_BEXTR 40
#define DZ_MN_BEXTR_XOP 41
#define DZ_MN_BLCFILL 42
#define DZ_MN_BLCI 43
#define DZ_MN_BLCIC 44
#define DZ_MN_BLCMSK 45
#define DZ_MN_BLCS 46
#define DZ_MN_BLENDPD 47
#define DZ_MN_BLENDPS 48
#define DZ_MN_BLENDVPD 49
#define DZ_MN_BLENDVPS 50
#define DZ_MN_BLSFILL 51
#define DZ_MN_BLSI 52
#define DZ_MN_BLSIC 53
#define DZ_MN_BLSMSK 54
#define DZ_MN_BLSR 55
#define DZ_MN_BNDCL 56
#define DZ_MN_BNDCN 57
#define DZ_MN_BNDCU 58
#define DZ_MN_BNDLDX 59
#define DZ_MN_BNDMK 60
#define DZ_MN_BNDMOV 61
#define DZ_MN_BNDSTX 62
#define DZ_MN_BOUND 63
#define DZ_MN_BSF 64
#define DZ_MN_BSR 65
#define DZ_MN_BSRINIT 66
#define DZ_MN_BSRMOVF 67
#define DZ_MN_BSRMOVH 68
#define DZ_MN_BSRMOVL 69
#define DZ_MN_BSWAP 70
#define DZ_MN_BT 71
#define DZ_MN_BTC 72
#define DZ_MN_BTR 73
#define DZ_MN_BTS 74
#define DZ_MN_BZHI 75
#define DZ_MN_CALL 76
#define DZ_MN_CALL_FAR 77
#define DZ_MN_CBW 78
#define DZ_MN_CCMPB 79
#define DZ_MN_CCMPBE 80
#define DZ_MN_CCMPF 81
#define DZ_MN_CCMPL 82
#define DZ_MN_CCMPLE 83
#define DZ_MN_CCMPNB 84
#define DZ_MN_CCMPNBE 85
#define DZ_MN_CCMPNL 86
#define DZ_MN_CCMPNLE 87
#define DZ_MN_CCMPNO 88
#define DZ_MN_CCMPNS 89
#define DZ_MN_CCMPNZ 90
#define DZ_MN_CCMPO 91
#define DZ_MN_CCMPS 92
#define DZ_MN_CCMPT 93
#define DZ_MN_CCMPZ 94
#define DZ_MN_CDQ 95
#define DZ_MN_CDQE 96
#define DZ_MN_CFCMOVB 97
#define DZ_MN_CFCMOVBE 98
#define DZ_MN_CFCMOVL 99
#define DZ_MN_CFCMOVLE 100
#define DZ_MN_CFCMOVNB 101
#define DZ_MN_CFCMOVNBE 102
#define DZ_MN_CFCMOVNL 103
#define DZ_MN_CFCMOVNLE 104
#define DZ_MN_CFCMOVNO 105
#define DZ_MN_CFCMOVNP 106
#define DZ_MN_CFCMOVNS 107
#define DZ_MN_CFCMOVNZ 108
#define DZ_MN_CFCMOVO 109
#define DZ_MN_CFCMOVP 110
#define DZ_MN_CFCMOVS 111
#define DZ_MN_CFCMOVZ 112
#define DZ_MN_CLAC 113
#define DZ_MN_CLC 114
#define DZ_MN_CLD 115
#define DZ_MN_CLDEMOTE 116
#define DZ_MN_CLFLUSH 117
#define DZ_MN_CLFLUSHOPT 118
#define DZ_MN_CLGI 119
#define DZ_MN_CLI 120
#define DZ_MN_CLRSSBSY 121
#define DZ_MN_CLTS 122
#define DZ_MN_CLUI 123
#define DZ_MN_CLWB 124
#define DZ_MN_CLZERO 125
#define DZ_MN_CMC 126
#define DZ_MN_CMOVB 127
#define DZ_MN_CMOVBE 128
#define DZ_MN_CMOVL 129
#define DZ_MN_CMOVLE 130
#define DZ_MN_CMOVNB 131
#define DZ_MN_CMOVNBE 132
#define DZ_MN_CMOVNL 133
#define DZ_MN_CMOVNLE 134
#define DZ_MN_CMOVNO 135
#define DZ_MN_CMOVNP 136
#define DZ_MN_CMOVNS 137
#define DZ_MN_CMOVNZ 138
#define DZ_MN_CMOVO 139
#define DZ_MN_CMOVP 140
#define DZ_MN_CMOVS 141
#define DZ_MN_CMOVZ 142
#define DZ_MN_CMP 143
#define DZ_MN_CMPBEXADD 144
#define DZ_MN_CMPBXADD 145
#define DZ_MN_CMPLEXADD 146
#define DZ_MN_CMPLXADD 147
#define DZ_MN_CMPNBEXADD 148
#define DZ_MN_CMPNBXADD 149
#define DZ_MN_CMPNLEXADD 150
#define DZ_MN_CMPNLXADD 151
#define DZ_MN_CMPNOXADD 152
#define DZ_MN_CMPNPXADD 153
#define DZ_MN_CMPNSXADD 154
#define DZ_MN_CMPNZXADD 155
#define DZ_MN_CMPOXADD 156
#define DZ_MN_CMPPD 157
#define DZ_MN_CMPPS 158
#define DZ_MN_CMPPXADD 159
#define DZ_MN_CMPSB 160
#define DZ_MN_CMPSD 161
#define DZ_MN_CMPSD_XMM 162
#define DZ_MN_CMPSQ 163
#define DZ_MN_CMPSS 164
#define DZ_MN_CMPSW 165
#define DZ_MN_CMPSXADD 166
#define DZ_MN_CMPXCHG 167
#define DZ_MN_CMPXCHG16B 168
#define DZ_MN_CMPXCHG8B 169
#define DZ_MN_CMPZXADD 170
#define DZ_MN_COMISD 171
#define DZ_MN_COMISS 172
#define DZ_MN_CPUID 173
#define DZ_MN_CQO 174
#define DZ_MN_CRC32 175
#define DZ_MN_CTESTB 176
#define DZ_MN_CTESTBE 177
#define DZ_MN_CTESTF 178
#define DZ_MN_CTESTL 179
#define DZ_MN_CTESTLE 180
#define DZ_MN_CTESTNB 181
#define DZ_MN_CTESTNBE 182
#define DZ_MN_CTESTNL 183
#define DZ_MN_CTESTNLE 184
#define DZ_MN_CTESTNO 185
#define DZ_MN_CTESTNS 186
#define DZ_MN_CTESTNZ 187
#define DZ_MN_CTESTO 188
#define DZ_MN_CTESTS 189
#define DZ_MN_CTESTT 190
#define DZ_MN_CTESTZ 191
#define DZ_MN_CVTDQ2PD 192
#define DZ_MN_CVTDQ2PS 193
#define DZ_MN_CVTPD2DQ 194
#define DZ_MN_CVTPD2PI 195
#define DZ_MN_CVTPD2PS 196
#define DZ_MN_CVTPI2PD 197
#define DZ_MN_CVTPI2PS 198
#define DZ_MN_CVTPS2DQ 199
#define DZ_MN_CVTPS2PD 200
#define DZ_MN_CVTPS2PI 201
#define DZ_MN_CVTSD2SI 202
#define DZ_MN_CVTSD2SS 203
#define DZ_MN_CVTSI2SD 204
#define DZ_MN_CVTSI2SS 205
#define DZ_MN_CVTSS2SD 206
#define DZ_MN_CVTSS2SI 207
#define DZ_MN_CVTTPD2DQ 208
#define DZ_MN_CVTTPD2PI 209
#define DZ_MN_CVTTPS2DQ 210
#define DZ_MN_CVTTPS2PI 211
#define DZ_MN_CVTTSD2SI 212
#define DZ_MN_CVTTSS2SI 213
#define DZ_MN_CWD 214
#define DZ_MN_CWDE 215
#define DZ_MN_DAA 216
#define DZ_MN_DAS 217
#define DZ_MN_DEC 218
#define DZ_MN_DIV 219
#define DZ_MN_DIVPD 220
#define DZ_MN_DIVPS 221
#define DZ_MN_DIVSD 222
#define DZ_MN_DIVSS 223
#define DZ_MN_DPPD 224
#define DZ_MN_DPPS 225
#define DZ_MN_EMMS 226
#define DZ_MN_ENCLS 227
#define DZ_MN_ENCLU 228
#define DZ_MN_ENCLV 229
#define DZ_MN_ENCODEKEY128 230
#define DZ_MN_ENCODEKEY256 231
#define DZ_MN_ENDBR32 232
#define DZ_MN_ENDBR64 233
#define DZ_MN_ENQCMD 234
#define DZ_MN_ENQCMDS 235
#define DZ_MN_ENTER 236
#define DZ_MN_ERETS 237
#define DZ_MN_ERETU 238
#define DZ_MN_EXTRACTPS 239
#define DZ_MN_EXTRQ 240
#define DZ_MN_F2XM1 241
#define DZ_MN_FABS 242
#define DZ_MN_FADD 243
#define DZ_MN_FADDP 244
#define DZ_MN_FBLD 245
#define DZ_MN_FBSTP 246
#define DZ_MN_FCHS 247
#define DZ_MN_FCMOVB 248
#define DZ_MN_FCMOVBE 249
#define DZ_MN_FCMOVE 250
#define DZ_MN_FCMOVNB 251
#define DZ_MN_FCMOVNBE 252
#define DZ_MN_FCMOVNE 253
#define DZ_MN_FCMOVNU 254
#define DZ_MN_FCMOVU 255
#define DZ_MN_FCOM 256
#define DZ_MN_FCOMI 257
#define DZ_MN_FCOMIP 258
#define DZ_MN_FCOMP 259
#define DZ_MN_FCOMPP 260
#define DZ_MN_FCOS 261
#define DZ_MN_FDECSTP 262
#define DZ_MN_FDISI8087_NOP 263
#define DZ_MN_FDIV 264
#define DZ_MN_FDIVP 265
#define DZ_MN_FDIVR 266
#define DZ_MN_FDIVRP 267
#define DZ_MN_FEMMS 268
#define DZ_MN_FENI8087_NOP 269
#define DZ_MN_FFREE 270
#define DZ_MN_FFREEP 271
#define DZ_MN_FIADD 272
#define DZ_MN_FICOM 273
#define DZ_MN_FICOMP 274
#define DZ_MN_FIDIV 275
#define DZ_MN_FIDIVR 276
#define DZ_MN_FILD 277
#define DZ_MN_FIMUL 278
#define DZ_MN_FINCSTP 279
#define DZ_MN_FIST 280
#define DZ_MN_FISTP 281
#define DZ_MN_FISTTP 282
#define DZ_MN_FISUB 283
#define DZ_MN_FISUBR 284
#define DZ_MN_FLD 285
#define DZ_MN_FLD1 286
#define DZ_MN_FLDCW 287
#define DZ_MN_FLDENV 288
#define DZ_MN_FLDL2E 289
#define DZ_MN_FLDL2T 290
#define DZ_MN_FLDLG2 291
#define DZ_MN_FLDLN2 292
#define DZ_MN_FLDPI 293
#define DZ_MN_FLDZ 294
#define DZ_MN_FMUL 295
#define DZ_MN_FMULP 296
#define DZ_MN_FNCLEX 297
#define DZ_MN_FNINIT 298
#define DZ_MN_FNOP 299
#define DZ_MN_FNSAVE 300
#define DZ_MN_FNSTCW 301
#define DZ_MN_FNSTENV 302
#define DZ_MN_FNSTSW 303
#define DZ_MN_FPATAN 304
#define DZ_MN_FPREM 305
#define DZ_MN_FPREM1 306
#define DZ_MN_FPTAN 307
#define DZ_MN_FRNDINT 308
#define DZ_MN_FRSTOR 309
#define DZ_MN_FSCALE 310
#define DZ_MN_FSETPM287_NOP 311
#define DZ_MN_FSIN 312
#define DZ_MN_FSINCOS 313
#define DZ_MN_FSQRT 314
#define DZ_MN_FST 315
#define DZ_MN_FSTP 316
#define DZ_MN_FSTPNCE 317
#define DZ_MN_FSUB 318
#define DZ_MN_FSUBP 319
#define DZ_MN_FSUBR 320
#define DZ_MN_FSUBRP 321
#define DZ_MN_FTST 322
#define DZ_MN_FUCOM 323
#define DZ_MN_FUCOMI 324
#define DZ_MN_FUCOMIP 325
#define DZ_MN_FUCOMP 326
#define DZ_MN_FUCOMPP 327
#define DZ_MN_FWAIT 328
#define DZ_MN_FXAM 329
#define DZ_MN_FXCH 330
#define DZ_MN_FXRSTOR 331
#define DZ_MN_FXRSTOR64 332
#define DZ_MN_FXSAVE 333
#define DZ_MN_FXSAVE64 334
#define DZ_MN_FXTRACT 335
#define DZ_MN_FYL2X 336
#define DZ_MN_FYL2XP1 337
#define DZ_MN_GETSEC 338
#define DZ_MN_GF2P8AFFINEINVQB 339
#define DZ_MN_GF2P8AFFINEQB 340
#define DZ_MN_GF2P8MULB 341
#define DZ_MN_HADDPD 342
#define DZ_MN_HADDPS 343
#define DZ_MN_HLT 344
#define DZ_MN_HRESET 345
#define DZ_MN_HSUBPD 346
#define DZ_MN_HSUBPS 347
#define DZ_MN_IBHF 348
#define DZ_MN_IDIV 349
#define DZ_MN_IMUL 350
#define DZ_MN_IN 351
#define DZ_MN_INC 352
#define DZ_MN_INCSSPD 353
#define DZ_MN_INCSSPQ 354
#define DZ_MN_INSB 355
#define DZ_MN_INSD 356
#define DZ_MN_INSERTPS 357
#define DZ_MN_INSERTQ 358
#define DZ_MN_INSW 359
#define DZ_MN_INT 360
#define DZ_MN_INT1 361
#define DZ_MN_INT3 362
#define DZ_MN_INTO 363
#define DZ_MN_INVD 364
#define DZ_MN_INVEPT 365
#define DZ_MN_INVLPG 366
#define DZ_MN_INVLPGA 367
#define DZ_MN_INVLPGB 368
#define DZ_MN_INVPCID 369
#define DZ_MN_INVVPID 370
#define DZ_MN_IRET 371
#define DZ_MN_IRETD 372
#define DZ_MN_IRETQ 373
#define DZ_MN_JB 374
#define DZ_MN_JBE 375
#define DZ_MN_JCXZ 376
#define DZ_MN_JECXZ 377
#define DZ_MN_JL 378
#define DZ_MN_JLE 379
#define DZ_MN_JMP 380
#define DZ_MN_JMPABS 381
#define DZ_MN_JMP_FAR 382
#define DZ_MN_JNB 383
#define DZ_MN_JNBE 384
#define DZ_MN_JNL 385
#define DZ_MN_JNLE 386
#define DZ_MN_JNO 387
#define DZ_MN_JNP 388
#define DZ_MN_JNS 389
#define DZ_MN_JNZ 390
#define DZ_MN_JO 391
#define DZ_MN_JP 392
#define DZ_MN_JRCXZ 393
#define DZ_MN_JS 394
#define DZ_MN_JZ 395
#define DZ_MN_KADDB 396
#define DZ_MN_KADDD 397
#define DZ_MN_KADDQ 398
#define DZ_MN_KADDW 399
#define DZ_MN_KANDB 400
#define DZ_MN_KANDD 401
#define DZ_MN_KANDNB 402
#define DZ_MN_KANDND 403
#define DZ_MN_KANDNQ 404
#define DZ_MN_KANDNW 405
#define DZ_MN_KANDQ 406
#define DZ_MN_KANDW 407
#define DZ_MN_KMOVB 408
#define DZ_MN_KMOVD 409
#define DZ_MN_KMOVQ 410
#define DZ_MN_KMOVW 411
#define DZ_MN_KNOTB 412
#define DZ_MN_KNOTD 413
#define DZ_MN_KNOTQ 414
#define DZ_MN_KNOTW 415
#define DZ_MN_KORB 416
#define DZ_MN_KORD 417
#define DZ_MN_KORQ 418
#define DZ_MN_KORTESTB 419
#define DZ_MN_KORTESTD 420
#define DZ_MN_KORTESTQ 421
#define DZ_MN_KORTESTW 422
#define DZ_MN_KORW 423
#define DZ_MN_KSHIFTLB 424
#define DZ_MN_KSHIFTLD 425
#define DZ_MN_KSHIFTLQ 426
#define DZ_MN_KSHIFTLW 427
#define DZ_MN_KSHIFTRB 428
#define DZ_MN_KSHIFTRD 429
#define DZ_MN_KSHIFTRQ 430
#define DZ_MN_KSHIFTRW 431
#define DZ_MN_KTESTB 432
#define DZ_MN_KTESTD 433
#define DZ_MN_KTESTQ 434
#define DZ_MN_KTESTW 435
#define DZ_MN_KUNPCKBW 436
#define DZ_MN_KUNPCKDQ 437
#define DZ_MN_KUNPCKWD 438
#define DZ_MN_KXNORB 439
#define DZ_MN_KXNORD 440
#define DZ_MN_KXNORQ 441
#define DZ_MN_KXNORW 442
#define DZ_MN_KXORB 443
#define DZ_MN_KXORD 444
#define DZ_MN_KXORQ 445
#define DZ_MN_KXORW 446
#define DZ_MN_LAHF 447
#define DZ_MN_LAR 448
#define DZ_MN_LDDQU 449
#define DZ_MN_LDMXCSR 450
#define DZ_MN_LDS 451
#define DZ_MN_LDTILECFG 452
#define DZ_MN_LEA 453
#define DZ_MN_LEAVE 454
#define DZ_MN_LES 455
#define DZ_MN_LFENCE 456
#define DZ_MN_LFS 457
#define DZ_MN_LGDT 458
#define DZ_MN_LGS 459
#define DZ_MN_LIDT 460
#define DZ_MN_LKGS 461
#define DZ_MN_LLDT 462
#define DZ_MN_LLWPCB 463
#define DZ_MN_LMSW 464
#define DZ_MN_LOADIWKEY 465
#define DZ_MN_LODSB 466
#define DZ_MN_LODSD 467
#define DZ_MN_LODSQ 468
#define DZ_MN_LODSW 469
#define DZ_MN_LOOP 470
#define DZ_MN_LOOPE 471
#define DZ_MN_LOOPNE 472
#define DZ_MN_LSL 473
#define DZ_MN_LSS 474
#define DZ_MN_LTR 475
#define DZ_MN_LWPINS 476
#define DZ_MN_LWPVAL 477
#define DZ_MN_LZCNT 478
#define DZ_MN_MASKMOVDQU 479
#define DZ_MN_MASKMOVQ 480
#define DZ_MN_MAXPD 481
#define DZ_MN_MAXPS 482
#define DZ_MN_MAXSD 483
#define DZ_MN_MAXSS 484
#define DZ_MN_MCOMMIT 485
#define DZ_MN_MFENCE 486
#define DZ_MN_MINPD 487
#define DZ_MN_MINPS 488
#define DZ_MN_MINSD 489
#define DZ_MN_MINSS 490
#define DZ_MN_MONITOR 491
#define DZ_MN_MONITORX 492
#define DZ_MN_MOV 493
#define DZ_MN_MOVAPD 494
#define DZ_MN_MOVAPS 495
#define DZ_MN_MOVBE 496
#define DZ_MN_MOVD 497
#define DZ_MN_MOVDDUP 498
#define DZ_MN_MOVDIR64B 499
#define DZ_MN_MOVDIRI 500
#define DZ_MN_MOVDQ2Q 501
#define DZ_MN_MOVDQA 502
#define DZ_MN_MOVDQU 503
#define DZ_MN_MOVHLPS 504
#define DZ_MN_MOVHPD 505
#define DZ_MN_MOVHPS 506
#define DZ_MN_MOVLHPS 507
#define DZ_MN_MOVLPD 508
#define DZ_MN_MOVLPS 509
#define DZ_MN_MOVMSKPD 510
#define DZ_MN_MOVMSKPS 511
#define DZ_MN_MOVNTDQ 512
#define DZ_MN_MOVNTDQA 513
#define DZ_MN_MOVNTI 514
#define DZ_MN_MOVNTPD 515
#define DZ_MN_MOVNTPS 516
#define DZ_MN_MOVNTQ 517
#define DZ_MN_MOVNTSD 518
#define DZ_MN_MOVNTSS 519
#define DZ_MN_MOVQ 520
#define DZ_MN_MOVQ2DQ 521
#define DZ_MN_MOVRS 522
#define DZ_MN_MOVSB 523
#define DZ_MN_MOVSD 524
#define DZ_MN_MOVSD_XMM 525
#define DZ_MN_MOVSHDUP 526
#define DZ_MN_MOVSLDUP 527
#define DZ_MN_MOVSQ 528
#define DZ_MN_MOVSS 529
#define DZ_MN_MOVSW 530
#define DZ_MN_MOVSX 531
#define DZ_MN_MOVSXD 532
#define DZ_MN_MOVUPD 533
#define DZ_MN_MOVUPS 534
#define DZ_MN_MOVZX 535
#define DZ_MN_MOV_CR 536
#define DZ_MN_MOV_DR 537
#define DZ_MN_MPSADBW 538
#define DZ_MN_MUL 539
#define DZ_MN_MULPD 540
#define DZ_MN_MULPS 541
#define DZ_MN_MULSD 542
#define DZ_MN_MULSS 543
#define DZ_MN_MULX 544
#define DZ_MN_MWAIT 545
#define DZ_MN_MWAITX 546
#define DZ_MN_NEG 547
#define DZ_MN_NOP 548
#define DZ_MN_NOT 549
#define DZ_MN_OR 550
#define DZ_MN_ORPD 551
#define DZ_MN_ORPS 552
#define DZ_MN_OUT 553
#define DZ_MN_OUTSB 554
#define DZ_MN_OUTSD 555
#define DZ_MN_OUTSW 556
#define DZ_MN_PABSB 557
#define DZ_MN_PABSD 558
#define DZ_MN_PABSW 559
#define DZ_MN_PACKSSDW 560
#define DZ_MN_PACKSSWB 561
#define DZ_MN_PACKUSDW 562
#define DZ_MN_PACKUSWB 563
#define DZ_MN_PADDB 564
#define DZ_MN_PADDD 565
#define DZ_MN_PADDQ 566
#define DZ_MN_PADDSB 567
#define DZ_MN_PADDSW 568
#define DZ_MN_PADDUSB 569
#define DZ_MN_PADDUSW 570
#define DZ_MN_PADDW 571
#define DZ_MN_PALIGNR 572
#define DZ_MN_PAND 573
#define DZ_MN_PANDN 574
#define DZ_MN_PAUSE 575
#define DZ_MN_PAVGB 576
#define DZ_MN_PAVGUSB 577
#define DZ_MN_PAVGW 578
#define DZ_MN_PBLENDVB 579
#define DZ_MN_PBLENDW 580
#define DZ_MN_PBNDKB 581
#define DZ_MN_PCLMULQDQ 582
#define DZ_MN_PCMPEQB 583
#define DZ_MN_PCMPEQD 584
#define DZ_MN_PCMPEQQ 585
#define DZ_MN_PCMPEQW 586
#define DZ_MN_PCMPESTRI 587
#define DZ_MN_PCMPESTRI64 588
#define DZ_MN_PCMPESTRM 589
#define DZ_MN_PCMPESTRM64 590
#define DZ_MN_PCMPGTB 591
#define DZ_MN_PCMPGTD 592
#define DZ_MN_PCMPGTQ 593
#define DZ_MN_PCMPGTW 594
#define DZ_MN_PCMPISTRI 595
#define DZ_MN_PCMPISTRI64 596
#define DZ_MN_PCMPISTRM 597
#define DZ_MN_PCONFIG 598
#define DZ_MN_PDEP 599
#define DZ_MN_PEXT 600
#define DZ_MN_PEXTRB 601
#define DZ_MN_PEXTRD 602
#define DZ_MN_PEXTRQ 603
#define DZ_MN_PEXTRW 604
#define DZ_MN_PEXTRW_SSE4 605
#define DZ_MN_PF2ID 606
#define DZ_MN_PF2IW 607
#define DZ_MN_PFACC 608
#define DZ_MN_PFADD 609
#define DZ_MN_PFCMPEQ 610
#define DZ_MN_PFCMPGE 611
#define DZ_MN_PFCMPGT 612
#define DZ_MN_PFMAX 613
#define DZ_MN_PFMIN 614
#define DZ_MN_PFMUL 615
#define DZ_MN_PFNACC 616
#define DZ_MN_PFPNACC 617
#define DZ_MN_PFRCP 618
#define DZ_MN_PFRCPIT1 619
#define DZ_MN_PFRCPIT2 620
#define DZ_MN_PFRSQIT1 621
#define DZ_MN_PFRSQRT 622
#define DZ_MN_PFSUB 623
#define DZ_MN_PFSUBR 624
#define DZ_MN_PHADDD 625
#define DZ_MN_PHADDSW 626
#define DZ_MN_PHADDW 627
#define DZ_MN_PHMINPOSUW 628
#define DZ_MN_PHSUBD 629
#define DZ_MN_PHSUBSW 630
#define DZ_MN_PHSUBW 631
#define DZ_MN_PI2FD 632
#define DZ_MN_PI2FW 633
#define DZ_MN_PINSRB 634
#define DZ_MN_PINSRD 635
#define DZ_MN_PINSRQ 636
#define DZ_MN_PINSRW 637
#define DZ_MN_PMADDUBSW 638
#define DZ_MN_PMADDWD 639
#define DZ_MN_PMAXSB 640
#define DZ_MN_PMAXSD 641
#define DZ_MN_PMAXSW 642
#define DZ_MN_PMAXUB 643
#define DZ_MN_PMAXUD 644
#define DZ_MN_PMAXUW 645
#define DZ_MN_PMINSB 646
#define DZ_MN_PMINSD 647
#define DZ_MN_PMINSW 648
#define DZ_MN_PMINUB 649
#define DZ_MN_PMINUD 650
#define DZ_MN_PMINUW 651
#define DZ_MN_PMOVMSKB 652
#define DZ_MN_PMOVSXBD 653
#define DZ_MN_PMOVSXBQ 654
#define DZ_MN_PMOVSXBW 655
#define DZ_MN_PMOVSXDQ 656
#define DZ_MN_PMOVSXWD 657
#define DZ_MN_PMOVSXWQ 658
#define DZ_MN_PMOVZXBD 659
#define DZ_MN_PMOVZXBQ 660
#define DZ_MN_PMOVZXBW 661
#define DZ_MN_PMOVZXDQ 662
#define DZ_MN_PMOVZXWD 663
#define DZ_MN_PMOVZXWQ 664
#define DZ_MN_PMULDQ 665
#define DZ_MN_PMULHRSW 666
#define DZ_MN_PMULHRW 667
#define DZ_MN_PMULHUW 668
#define DZ_MN_PMULHW 669
#define DZ_MN_PMULLD 670
#define DZ_MN_PMULLW 671
#define DZ_MN_PMULUDQ 672
#define DZ_MN_POP 673
#define DZ_MN_POP2 674
#define DZ_MN_POP2P 675
#define DZ_MN_POPA 676
#define DZ_MN_POPAD 677
#define DZ_MN_POPCNT 678
#define DZ_MN_POPF 679
#define DZ_MN_POPFD 680
#define DZ_MN_POPFQ 681
#define DZ_MN_POPP 682
#define DZ_MN_POR 683
#define DZ_MN_PREFETCHIT0 684
#define DZ_MN_PREFETCHIT1 685
#define DZ_MN_PREFETCHNTA 686
#define DZ_MN_PREFETCHRST2 687
#define DZ_MN_PREFETCHT0 688
#define DZ_MN_PREFETCHT1 689
#define DZ_MN_PREFETCHT2 690
#define DZ_MN_PREFETCHW 691
#define DZ_MN_PREFETCHWT1 692
#define DZ_MN_PREFETCH_EXCLUSIVE 693
#define DZ_MN_PREFETCH_RESERVED 694
#define DZ_MN_PSADBW 695
#define DZ_MN_PSHUFB 696
#define DZ_MN_PSHUFD 697
#define DZ_MN_PSHUFHW 698
#define DZ_MN_PSHUFLW 699
#define DZ_MN_PSHUFW 700
#define DZ_MN_PSIGNB 701
#define DZ_MN_PSIGND 702
#define DZ_MN_PSIGNW 703
#define DZ_MN_PSLLD 704
#define DZ_MN_PSLLDQ 705
#define DZ_MN_PSLLQ 706
#define DZ_MN_PSLLW 707
#define DZ_MN_PSMASH 708
#define DZ_MN_PSRAD 709
#define DZ_MN_PSRAW 710
#define DZ_MN_PSRLD 711
#define DZ_MN_PSRLDQ 712
#define DZ_MN_PSRLQ 713
#define DZ_MN_PSRLW 714
#define DZ_MN_PSUBB 715
#define DZ_MN_PSUBD 716
#define DZ_MN_PSUBQ 717
#define DZ_MN_PSUBSB 718
#define DZ_MN_PSUBSW 719
#define DZ_MN_PSUBUSB 720
#define DZ_MN_PSUBUSW 721
#define DZ_MN_PSUBW 722
#define DZ_MN_PSWAPD 723
#define DZ_MN_PTEST 724
#define DZ_MN_PTWRITE 725
#define DZ_MN_PUNPCKHBW 726
#define DZ_MN_PUNPCKHDQ 727
#define DZ_MN_PUNPCKHQDQ 728
#define DZ_MN_PUNPCKHWD 729
#define DZ_MN_PUNPCKLBW 730
#define DZ_MN_PUNPCKLDQ 731
#define DZ_MN_PUNPCKLQDQ 732
#define DZ_MN_PUNPCKLWD 733
#define DZ_MN_PUSH 734
#define DZ_MN_PUSH2 735
#define DZ_MN_PUSH2P 736
#define DZ_MN_PUSHA 737
#define DZ_MN_PUSHAD 738
#define DZ_MN_PUSHF 739
#define DZ_MN_PUSHFD 740
#define DZ_MN_PUSHFQ 741
#define DZ_MN_PUSHP 742
#define DZ_MN_PVALIDATE 743
#define DZ_MN_PXOR 744
#define DZ_MN_RCL 745
#define DZ_MN_RCPPS 746
#define DZ_MN_RCPSS 747
#define DZ_MN_RCR 748
#define DZ_MN_RDFSBASE 749
#define DZ_MN_RDGSBASE 750
#define DZ_MN_RDMSR 751
#define DZ_MN_RDMSRLIST 752
#define DZ_MN_RDPID 753
#define DZ_MN_RDPKRU 754
#define DZ_MN_RDPMC 755
#define DZ_MN_RDPRU 756
#define DZ_MN_RDRAND 757
#define DZ_MN_RDSEED 758
#define DZ_MN_RDSSPD 759
#define DZ_MN_RDSSPQ 760
#define DZ_MN_RDTSC 761
#define DZ_MN_RDTSCP 762
#define DZ_MN_RET 763
#define DZ_MN_RET_FAR 764
#define DZ_MN_RMPADJUST 765
#define DZ_MN_RMPUPDATE 766
#define DZ_MN_ROL 767
#define DZ_MN_ROR 768
#define DZ_MN_RORX 769
#define DZ_MN_ROUNDPD 770
#define DZ_MN_ROUNDPS 771
#define DZ_MN_ROUNDSD 772
#define DZ_MN_ROUNDSS 773
#define DZ_MN_RSM 774
#define DZ_MN_RSQRTPS 775
#define DZ_MN_RSQRTSS 776
#define DZ_MN_RSTORSSP 777
#define DZ_MN_SAHF 778
#define DZ_MN_SALC 779
#define DZ_MN_SAR 780
#define DZ_MN_SARX 781
#define DZ_MN_SAVEPREVSSP 782
#define DZ_MN_SBB 783
#define DZ_MN_SCASB 784
#define DZ_MN_SCASD 785
#define DZ_MN_SCASQ 786
#define DZ_MN_SCASW 787
#define DZ_MN_SEAMCALL 788
#define DZ_MN_SEAMOPS 789
#define DZ_MN_SEAMRET 790
#define DZ_MN_SENDUIPI 791
#define DZ_MN_SERIALIZE 792
#define DZ_MN_SETB 793
#define DZ_MN_SETBE 794
#define DZ_MN_SETL 795
#define DZ_MN_SETLE 796
#define DZ_MN_SETNB 797
#define DZ_MN_SETNBE 798
#define DZ_MN_SETNL 799
#define DZ_MN_SETNLE 800
#define DZ_MN_SETNO 801
#define DZ_MN_SETNP 802
#define DZ_MN_SETNS 803
#define DZ_MN_SETNZ 804
#define DZ_MN_SETO 805
#define DZ_MN_SETP 806
#define DZ_MN_SETS 807
#define DZ_MN_SETSSBSY 808
#define DZ_MN_SETZ 809
#define DZ_MN_SFENCE 810
#define DZ_MN_SGDT 811
#define DZ_MN_SHA1MSG1 812
#define DZ_MN_SHA1MSG2 813
#define DZ_MN_SHA1NEXTE 814
#define DZ_MN_SHA1RNDS4 815
#define DZ_MN_SHA256MSG1 816
#define DZ_MN_SHA256MSG2 817
#define DZ_MN_SHA256RNDS2 818
#define DZ_MN_SHL 819
#define DZ_MN_SHLD 820
#define DZ_MN_SHLX 821
#define DZ_MN_SHR 822
#define DZ_MN_SHRD 823
#define DZ_MN_SHRX 824
#define DZ_MN_SHUFPD 825
#define DZ_MN_SHUFPS 826
#define DZ_MN_SIDT 827
#define DZ_MN_SKINIT 828
#define DZ_MN_SLDT 829
#define DZ_MN_SLWPCB 830
#define DZ_MN_SMSW 831
#define DZ_MN_SQRTPD 832
#define DZ_MN_SQRTPS 833
#define DZ_MN_SQRTSD 834
#define DZ_MN_SQRTSS 835
#define DZ_MN_STAC 836
#define DZ_MN_STC 837
#define DZ_MN_STD 838
#define DZ_MN_STGI 839
#define DZ_MN_STI 840
#define DZ_MN_STMXCSR 841
#define DZ_MN_STOSB 842
#define DZ_MN_STOSD 843
#define DZ_MN_STOSQ 844
#define DZ_MN_STOSW 845
#define DZ_MN_STR 846
#define DZ_MN_STTILECFG 847
#define DZ_MN_STUI 848
#define DZ_MN_SUB 849
#define DZ_MN_SUBPD 850
#define DZ_MN_SUBPS 851
#define DZ_MN_SUBSD 852
#define DZ_MN_SUBSS 853
#define DZ_MN_SWAPGS 854
#define DZ_MN_SYSCALL 855
#define DZ_MN_SYSCALL_AMD 856
#define DZ_MN_SYSENTER 857
#define DZ_MN_SYSEXIT 858
#define DZ_MN_SYSRET 859
#define DZ_MN_SYSRET64 860
#define DZ_MN_SYSRET_AMD 861
#define DZ_MN_T1MSKC 862
#define DZ_MN_TCMMIMFP16PS 863
#define DZ_MN_TCMMRLFP16PS 864
#define DZ_MN_TCVTROWD2PS 865
#define DZ_MN_TCVTROWPS2BF16H 866
#define DZ_MN_TCVTROWPS2BF16L 867
#define DZ_MN_TCVTROWPS2PHH 868
#define DZ_MN_TCVTROWPS2PHL 869
#define DZ_MN_TDCALL 870
#define DZ_MN_TDPBF16PS 871
#define DZ_MN_TDPBF8PS 872
#define DZ_MN_TDPBHF8PS 873
#define DZ_MN_TDPBSSD 874
#define DZ_MN_TDPBSUD 875
#define DZ_MN_TDPBUSD 876
#define DZ_MN_TDPBUUD 877
#define DZ_MN_TDPFP16PS 878
#define DZ_MN_TDPHBF8PS 879
#define DZ_MN_TDPHF8PS 880
#define DZ_MN_TEST 881
#define DZ_MN_TESTUI 882
#define DZ_MN_TILELOADD 883
#define DZ_MN_TILELOADDRS 884
#define DZ_MN_TILELOADDRST1 885
#define DZ_MN_TILELOADDT1 886
#define DZ_MN_TILEMOVCOL 887
#define DZ_MN_TILEMOVROW 888
#define DZ_MN_TILERELEASE 889
#define DZ_MN_TILESTORED 890
#define DZ_MN_TILEZERO 891
#define DZ_MN_TLBSYNC 892
#define DZ_MN_TOP1PD 893
#define DZ_MN_TOP1PS 894
#define DZ_MN_TOP2BF16PS 895
#define DZ_MN_TOP2PHPS 896
#define DZ_MN_TOP4BSSD 897
#define DZ_MN_TOP4BSUD 898
#define DZ_MN_TOP4BUSD 899
#define DZ_MN_TOP4BUUD 900
#define DZ_MN_TOP4MXBF8PS 901
#define DZ_MN_TOP4MXBHF8PS 902
#define DZ_MN_TOP4MXBSSPS 903
#define DZ_MN_TOP4MXBSUPS 904
#define DZ_MN_TOP4MXBUSPS 905
#define DZ_MN_TOP4MXBUUPS 906
#define DZ_MN_TOP4MXHBF8PS 907
#define DZ_MN_TOP4MXHF8PS 908
#define DZ_MN_TOP8FMXBF4PS 909
#define DZ_MN_TOP8FMXNSSPS 910
#define DZ_MN_TOP8FMXNSUPS 911
#define DZ_MN_TOP8FMXNUSPS 912
#define DZ_MN_TOP8FMXNUUPS 913
#define DZ_MN_TPAUSE 914
#define DZ_MN_TZCNT 915
#define DZ_MN_TZMSK 916
#define DZ_MN_UCOMISD 917
#define DZ_MN_UCOMISS 918
#define DZ_MN_UD0 919
#define DZ_MN_UD1 920
#define DZ_MN_UD2 921
#define DZ_MN_UDB 922
#define DZ_MN_UIRET 923
#define DZ_MN_UMONITOR 924
#define DZ_MN_UMWAIT 925
#define DZ_MN_UNPCKHPD 926
#define DZ_MN_UNPCKHPS 927
#define DZ_MN_UNPCKLPD 928
#define DZ_MN_UNPCKLPS 929
#define DZ_MN_URDMSR 930
#define DZ_MN_UWRMSR 931
#define DZ_MN_V4FMADDPS 932
#define DZ_MN_V4FMADDSS 933
#define DZ_MN_V4FNMADDPS 934
#define DZ_MN_V4FNMADDSS 935
#define DZ_MN_VADDBF16 936
#define DZ_MN_VADDPD 937
#define DZ_MN_VADDPH 938
#define DZ_MN_VADDPS 939
#define DZ_MN_VADDSD 940
#define DZ_MN_VADDSH 941
#define DZ_MN_VADDSS 942
#define DZ_MN_VADDSUBPD 943
#define DZ_MN_VADDSUBPS 944
#define DZ_MN_VAESDEC 945
#define DZ_MN_VAESDECLAST 946
#define DZ_MN_VAESENC 947
#define DZ_MN_VAESENCLAST 948
#define DZ_MN_VAESIMC 949
#define DZ_MN_VAESKEYGENASSIST 950
#define DZ_MN_VALIGND 951
#define DZ_MN_VALIGNQ 952
#define DZ_MN_VANDNPD 953
#define DZ_MN_VANDNPS 954
#define DZ_MN_VANDPD 955
#define DZ_MN_VANDPS 956
#define DZ_MN_VBCSTNEBF162PS 957
#define DZ_MN_VBCSTNESH2PS 958
#define DZ_MN_VBITREV 959
#define DZ_MN_VBLENDMPD 960
#define DZ_MN_VBLENDMPS 961
#define DZ_MN_VBLENDPD 962
#define DZ_MN_VBLENDPS 963
#define DZ_MN_VBLENDVPD 964
#define DZ_MN_VBLENDVPS 965
#define DZ_MN_VBMACOR16X16X16 966
#define DZ_MN_VBMACXOR16X16X16 967
#define DZ_MN_VBROADCASTF128 968
#define DZ_MN_VBROADCASTF32X2 969
#define DZ_MN_VBROADCASTF32X4 970
#define DZ_MN_VBROADCASTF32X8 971
#define DZ_MN_VBROADCASTF64X2 972
#define DZ_MN_VBROADCASTF64X4 973
#define DZ_MN_VBROADCASTI128 974
#define DZ_MN_VBROADCASTI32X2 975
#define DZ_MN_VBROADCASTI32X4 976
#define DZ_MN_VBROADCASTI32X8 977
#define DZ_MN_VBROADCASTI64X2 978
#define DZ_MN_VBROADCASTI64X4 979
#define DZ_MN_VBROADCASTSD 980
#define DZ_MN_VBROADCASTSS 981
#define DZ_MN_VCMPBF16 982
#define DZ_MN_VCMPPD 983
#define DZ_MN_VCMPPH 984
#define DZ_MN_VCMPPS 985
#define DZ_MN_VCMPSD 986
#define DZ_MN_VCMPSH 987
#define DZ_MN_VCMPSS 988
#define DZ_MN_VCOMISBF16 989
#define DZ_MN_VCOMISD 990
#define DZ_MN_VCOMISH 991
#define DZ_MN_VCOMISS 992
#define DZ_MN_VCOMPRESSPD 993
#define DZ_MN_VCOMPRESSPS 994
#define DZ_MN_VCOMXSD 995
#define DZ_MN_VCOMXSH 996
#define DZ_MN_VCOMXSS 997
#define DZ_MN_VCVT2BF162BF4S 998
#define DZ_MN_VCVT2BF162BF8 999
#define DZ_MN_VCVT2BF162BF8S 1000
#define DZ_MN_VCVT2BF162HF8 1001
#define DZ_MN_VCVT2BF162HF8S 1002
#define DZ_MN_VCVT2BF162SNS 1003
#define DZ_MN_VCVT2BF162UF8 1004
#define DZ_MN_VCVT2BF162UF8S 1005
#define DZ_MN_VCVT2BF162UNS 1006
#define DZ_MN_VCVT2PH2BF4S 1007
#define DZ_MN_VCVT2PH2BF8 1008
#define DZ_MN_VCVT2PH2BF8S 1009
#define DZ_MN_VCVT2PH2HF8 1010
#define DZ_MN_VCVT2PH2HF8S 1011
#define DZ_MN_VCVT2PH2SNS 1012
#define DZ_MN_VCVT2PH2UNS 1013
#define DZ_MN_VCVT2PS2PHX 1014
#define DZ_MN_VCVTBF162BF4S 1015
#define DZ_MN_VCVTBF162BF8 1016
#define DZ_MN_VCVTBF162BF8S 1017
#define DZ_MN_VCVTBF162HF8 1018
#define DZ_MN_VCVTBF162HF8S 1019
#define DZ_MN_VCVTBF162IBS 1020
#define DZ_MN_VCVTBF162IUBS 1021
#define DZ_MN_VCVTBF162SNS 1022
#define DZ_MN_VCVTBF162UF8 1023
#define DZ_MN_VCVTBF162UF8S 1024
#define DZ_MN_VCVTBF162UNS 1025
#define DZ_MN_VCVTBF42HF8 1026
#define DZ_MN_VCVTBF62HF8 1027
#define DZ_MN_VCVTBF82BF16 1028
#define DZ_MN_VCVTBF82BF4S 1029
#define DZ_MN_VCVTBF82BF6S 1030
#define DZ_MN_VCVTBF82PS 1031
#define DZ_MN_VCVTBIASBF162BF4S 1032
#define DZ_MN_VCVTBIASBF162BF8 1033
#define DZ_MN_VCVTBIASBF162BF8S 1034
#define DZ_MN_VCVTBIASBF162HF8 1035
#define DZ_MN_VCVTBIASBF162HF8S 1036
#define DZ_MN_VCVTBIASPH2BF4S 1037
#define DZ_MN_VCVTBIASPH2BF8 1038
#define DZ_MN_VCVTBIASPH2BF8S 1039
#define DZ_MN_VCVTBIASPH2HF8 1040
#define DZ_MN_VCVTBIASPH2HF8S 1041
#define DZ_MN_VCVTBIASPS2BF8 1042
#define DZ_MN_VCVTBIASPS2BF8S 1043
#define DZ_MN_VCVTBIASPS2HF8 1044
#define DZ_MN_VCVTBIASPS2HF8S 1045
#define DZ_MN_VCVTDQ2PD 1046
#define DZ_MN_VCVTDQ2PH 1047
#define DZ_MN_VCVTDQ2PS 1048
#define DZ_MN_VCVTHF62HF8 1049
#define DZ_MN_VCVTHF82BF16 1050
#define DZ_MN_VCVTHF82BF4S 1051
#define DZ_MN_VCVTHF82HF6S 1052
#define DZ_MN_VCVTHF82PH 1053
#define DZ_MN_VCVTHF82PS 1054
#define DZ_MN_VCVTNE2PS2BF16 1055
#define DZ_MN_VCVTNEEBF162PS 1056
#define DZ_MN_VCVTNEEPH2PS 1057
#define DZ_MN_VCVTNEOBF162PS 1058
#define DZ_MN_VCVTNEOPH2PS 1059
#define DZ_MN_VCVTNEPS2BF16 1060
#define DZ_MN_VCVTPD2DQ 1061
#define DZ_MN_VCVTPD2PH 1062
#define DZ_MN_VCVTPD2PS 1063
#define DZ_MN_VCVTPD2QQ 1064
#define DZ_MN_VCVTPD2UDQ 1065
#define DZ_MN_VCVTPD2UQQ 1066
#define DZ_MN_VCVTPH2BF4S 1067
#define DZ_MN_VCVTPH2BF8 1068
#define DZ_MN_VCVTPH2BF8S 1069
#define DZ_MN_VCVTPH2DQ 1070
#define DZ_MN_VCVTPH2HF8 1071
#define DZ_MN_VCVTPH2HF8S 1072
#define DZ_MN_VCVTPH2IBS 1073
#define DZ_MN_VCVTPH2IUBS 1074
#define DZ_MN_VCVTPH2PD 1075
#define DZ_MN_VCVTPH2PS 1076
#define DZ_MN_VCVTPH2PSX 1077
#define DZ_MN_VCVTPH2QQ 1078
#define DZ_MN_VCVTPH2SNS 1079
#define DZ_MN_VCVTPH2UDQ 1080
#define DZ_MN_VCVTPH2UNS 1081
#define DZ_MN_VCVTPH2UQQ 1082
#define DZ_MN_VCVTPH2UW 1083
#define DZ_MN_VCVTPH2W 1084
#define DZ_MN_VCVTPS2BF8 1085
#define DZ_MN_VCVTPS2BF8S 1086
#define DZ_MN_VCVTPS2DQ 1087
#define DZ_MN_VCVTPS2HF8 1088
#define DZ_MN_VCVTPS2HF8S 1089
#define DZ_MN_VCVTPS2IBS 1090
#define DZ_MN_VCVTPS2IUBS 1091
#define DZ_MN_VCVTPS2PD 1092
#define DZ_MN_VCVTPS2PH 1093
#define DZ_MN_VCVTPS2PHX 1094
#define DZ_MN_VCVTPS2QQ 1095
#define DZ_MN_VCVTPS2UDQ 1096
#define DZ_MN_VCVTPS2UQQ 1097
#define DZ_MN_VCVTQQ2PD 1098
#define DZ_MN_VCVTQQ2PH 1099
#define DZ_MN_VCVTQQ2PS 1100
#define DZ_MN_VCVTROPS2HF8 1101
#define DZ_MN_VCVTROPS2HF8S 1102
#define DZ_MN_VCVTSD2SH 1103
#define DZ_MN_VCVTSD2SI 1104
#define DZ_MN_VCVTSD2SS 1105
#define DZ_MN_VCVTSD2USI 1106
#define DZ_MN_VCVTSH2SD 1107
#define DZ_MN_VCVTSH2SI 1108
#define DZ_MN_VCVTSH2SS 1109
#define DZ_MN_VCVTSH2USI 1110
#define DZ_MN_VCVTSI2SD 1111
#define DZ_MN_VCVTSI2SH 1112
#define DZ_MN_VCVTSI2SS 1113
#define DZ_MN_VCVTSS2SD 1114
#define DZ_MN_VCVTSS2SH 1115
#define DZ_MN_VCVTSS2SI 1116
#define DZ_MN_VCVTSS2USI 1117
#define DZ_MN_VCVTTBF162IBS 1118
#define DZ_MN_VCVTTBF162IUBS 1119
#define DZ_MN_VCVTTPD2DQ 1120
#define DZ_MN_VCVTTPD2DQS 1121
#define DZ_MN_VCVTTPD2QQ 1122
#define DZ_MN_VCVTTPD2QQS 1123
#define DZ_MN_VCVTTPD2UDQ 1124
#define DZ_MN_VCVTTPD2UDQS 1125
#define DZ_MN_VCVTTPD2UQQ 1126
#define DZ_MN_VCVTTPD2UQQS 1127
#define DZ_MN_VCVTTPH2DQ 1128
#define DZ_MN_VCVTTPH2IBS 1129
#define DZ_MN_VCVTTPH2IUBS 1130
#define DZ_MN_VCVTTPH2QQ 1131
#define DZ_MN_VCVTTPH2UDQ 1132
#define DZ_MN_VCVTTPH2UQQ 1133
#define DZ_MN_VCVTTPH2UW 1134
#define DZ_MN_VCVTTPH2W 1135
#define DZ_MN_VCVTTPS2DQ 1136
#define DZ_MN_VCVTTPS2DQS 1137
#define DZ_MN_VCVTTPS2IBS 1138
#define DZ_MN_VCVTTPS2IUBS 1139
#define DZ_MN_VCVTTPS2QQ 1140
#define DZ_MN_VCVTTPS2QQS 1141
#define DZ_MN_VCVTTPS2UDQ 1142
#define DZ_MN_VCVTTPS2UDQS 1143
#define DZ_MN_VCVTTPS2UQQ 1144
#define DZ_MN_VCVTTPS2UQQS 1145
#define DZ_MN_VCVTTSD2SI 1146
#define DZ_MN_VCVTTSD2SIS 1147
#define DZ_MN_VCVTTSD2USI 1148
#define DZ_MN_VCVTTSD2USIS 1149
#define DZ_MN_VCVTTSH2SI 1150
#define DZ_MN_VCVTTSH2USI 1151
#define DZ_MN_VCVTTSS2SI 1152
#define DZ_MN_VCVTTSS2SIS 1153
#define DZ_MN_VCVTTSS2USI 1154
#define DZ_MN_VCVTTSS2USIS 1155
#define DZ_MN_VCVTUDQ2PD 1156
#define DZ_MN_VCVTUDQ2PH 1157
#define DZ_MN_VCVTUDQ2PS 1158
#define DZ_MN_VCVTUQQ2PD 1159
#define DZ_MN_VCVTUQQ2PH 1160
#define DZ_MN_VCVTUQQ2PS 1161
#define DZ_MN_VCVTUSI2SD 1162
#define DZ_MN_VCVTUSI2SH 1163
#define DZ_MN_VCVTUSI2SS 1164
#define DZ_MN_VCVTUW2PH 1165
#define DZ_MN_VCVTW2PH 1166
#define DZ_MN_VDBPSADBW 1167
#define DZ_MN_VDIVBF16 1168
#define DZ_MN_VDIVPD 1169
#define DZ_MN_VDIVPH 1170
#define DZ_MN_VDIVPS 1171
#define DZ_MN_VDIVSD 1172
#define DZ_MN_VDIVSH 1173
#define DZ_MN_VDIVSS 1174
#define DZ_MN_VDPBF16PS 1175
#define DZ_MN_VDPPD 1176
#define DZ_MN_VDPPHPS 1177
#define DZ_MN_VDPPS 1178
#define DZ_MN_VERR 1179
#define DZ_MN_VERW 1180
#define DZ_MN_VEXP2PD 1181
#define DZ_MN_VEXP2PS 1182
#define DZ_MN_VEXPANDPD 1183
#define DZ_MN_VEXPANDPS 1184
#define DZ_MN_VEXTRACTF128 1185
#define DZ_MN_VEXTRACTF32X4 1186
#define DZ_MN_VEXTRACTF32X8 1187
#define DZ_MN_VEXTRACTF64X2 1188
#define DZ_MN_VEXTRACTF64X4 1189
#define DZ_MN_VEXTRACTI128 1190
#define DZ_MN_VEXTRACTI32X4 1191
#define DZ_MN_VEXTRACTI32X8 1192
#define DZ_MN_VEXTRACTI64X2 1193
#define DZ_MN_VEXTRACTI64X4 1194
#define DZ_MN_VEXTRACTPS 1195
#define DZ_MN_VFCMADDCPH 1196
#define DZ_MN_VFCMADDCSH 1197
#define DZ_MN_VFCMULCPH 1198
#define DZ_MN_VFCMULCSH 1199
#define DZ_MN_VFIXUPIMMPD 1200
#define DZ_MN_VFIXUPIMMPS 1201
#define DZ_MN_VFIXUPIMMSD 1202
#define DZ_MN_VFIXUPIMMSS 1203
#define DZ_MN_VFMADD132BF16 1204
#define DZ_MN_VFMADD132PD 1205
#define DZ_MN_VFMADD132PH 1206
#define DZ_MN_VFMADD132PS 1207
#define DZ_MN_VFMADD132SD 1208
#define DZ_MN_VFMADD132SH 1209
#define DZ_MN_VFMADD132SS 1210
#define DZ_MN_VFMADD213BF16 1211
#define DZ_MN_VFMADD213PD 1212
#define DZ_MN_VFMADD213PH 1213
#define DZ_MN_VFMADD213PS 1214
#define DZ_MN_VFMADD213SD 1215
#define DZ_MN_VFMADD213SH 1216
#define DZ_MN_VFMADD213SS 1217
#define DZ_MN_VFMADD231BF16 1218
#define DZ_MN_VFMADD231PD 1219
#define DZ_MN_VFMADD231PH 1220
#define DZ_MN_VFMADD231PS 1221
#define DZ_MN_VFMADD231SD 1222
#define DZ_MN_VFMADD231SH 1223
#define DZ_MN_VFMADD231SS 1224
#define DZ_MN_VFMADDCPH 1225
#define DZ_MN_VFMADDCSH 1226
#define DZ_MN_VFMADDPD 1227
#define DZ_MN_VFMADDPS 1228
#define DZ_MN_VFMADDSD 1229
#define DZ_MN_VFMADDSS 1230
#define DZ_MN_VFMADDSUB132PD 1231
#define DZ_MN_VFMADDSUB132PH 1232
#define DZ_MN_VFMADDSUB132PS 1233
#define DZ_MN_VFMADDSUB213PD 1234
#define DZ_MN_VFMADDSUB213PH 1235
#define DZ_MN_VFMADDSUB213PS 1236
#define DZ_MN_VFMADDSUB231PD 1237
#define DZ_MN_VFMADDSUB231PH 1238
#define DZ_MN_VFMADDSUB231PS 1239
#define DZ_MN_VFMADDSUBPD 1240
#define DZ_MN_VFMADDSUBPS 1241
#define DZ_MN_VFMSUB132BF16 1242
#define DZ_MN_VFMSUB132PD 1243
#define DZ_MN_VFMSUB132PH 1244
#define DZ_MN_VFMSUB132PS 1245
#define DZ_MN_VFMSUB132SD 1246
#define DZ_MN_VFMSUB132SH 1247
#define DZ_MN_VFMSUB132SS 1248
#define DZ_MN_VFMSUB213BF16 1249
#define DZ_MN_VFMSUB213PD 1250
#define DZ_MN_VFMSUB213PH 1251
#define DZ_MN_VFMSUB213PS 1252
#define DZ_MN_VFMSUB213SD 1253
#define DZ_MN_VFMSUB213SH 1254
#define DZ_MN_VFMSUB213SS 1255
#define DZ_MN_VFMSUB231BF16 1256
#define DZ_MN_VFMSUB231PD 1257
#define DZ_MN_VFMSUB231PH 1258
#define DZ_MN_VFMSUB231PS 1259
#define DZ_MN_VFMSUB231SD 1260
#define DZ_MN_VFMSUB231SH 1261
#define DZ_MN_VFMSUB231SS 1262
#define DZ_MN_VFMSUBADD132PD 1263
#define DZ_MN_VFMSUBADD132PH 1264
#define DZ_MN_VFMSUBADD132PS 1265
#define DZ_MN_VFMSUBADD213PD 1266
#define DZ_MN_VFMSUBADD213PH 1267
#define DZ_MN_VFMSUBADD213PS 1268
#define DZ_MN_VFMSUBADD231PD 1269
#define DZ_MN_VFMSUBADD231PH 1270
#define DZ_MN_VFMSUBADD231PS 1271
#define DZ_MN_VFMSUBADDPD 1272
#define DZ_MN_VFMSUBADDPS 1273
#define DZ_MN_VFMSUBPD 1274
#define DZ_MN_VFMSUBPS 1275
#define DZ_MN_VFMSUBSD 1276
#define DZ_MN_VFMSUBSS 1277
#define DZ_MN_VFMULCPH 1278
#define DZ_MN_VFMULCSH 1279
#define DZ_MN_VFNMADD132BF16 1280
#define DZ_MN_VFNMADD132PD 1281
#define DZ_MN_VFNMADD132PH 1282
#define DZ_MN_VFNMADD132PS 1283
#define DZ_MN_VFNMADD132SD 1284
#define DZ_MN_VFNMADD132SH 1285
#define DZ_MN_VFNMADD132SS 1286
#define DZ_MN_VFNMADD213BF16 1287
#define DZ_MN_VFNMADD213PD 1288
#define DZ_MN_VFNMADD213PH 1289
#define DZ_MN_VFNMADD213PS 1290
#define DZ_MN_VFNMADD213SD 1291
#define DZ_MN_VFNMADD213SH 1292
#define DZ_MN_VFNMADD213SS 1293
#define DZ_MN_VFNMADD231BF16 1294
#define DZ_MN_VFNMADD231PD 1295
#define DZ_MN_VFNMADD231PH 1296
#define DZ_MN_VFNMADD231PS 1297
#define DZ_MN_VFNMADD231SD 1298
#define DZ_MN_VFNMADD231SH 1299
#define DZ_MN_VFNMADD231SS 1300
#define DZ_MN_VFNMADDPD 1301
#define DZ_MN_VFNMADDPS 1302
#define DZ_MN_VFNMADDSD 1303
#define DZ_MN_VFNMADDSS 1304
#define DZ_MN_VFNMSUB132BF16 1305
#define DZ_MN_VFNMSUB132PD 1306
#define DZ_MN_VFNMSUB132PH 1307
#define DZ_MN_VFNMSUB132PS 1308
#define DZ_MN_VFNMSUB132SD 1309
#define DZ_MN_VFNMSUB132SH 1310
#define DZ_MN_VFNMSUB132SS 1311
#define DZ_MN_VFNMSUB213BF16 1312
#define DZ_MN_VFNMSUB213PD 1313
#define DZ_MN_VFNMSUB213PH 1314
#define DZ_MN_VFNMSUB213PS 1315
#define DZ_MN_VFNMSUB213SD 1316
#define DZ_MN_VFNMSUB213SH 1317
#define DZ_MN_VFNMSUB213SS 1318
#define DZ_MN_VFNMSUB231BF16 1319
#define DZ_MN_VFNMSUB231PD 1320
#define DZ_MN_VFNMSUB231PH 1321
#define DZ_MN_VFNMSUB231PS 1322
#define DZ_MN_VFNMSUB231SD 1323
#define DZ_MN_VFNMSUB231SH 1324
#define DZ_MN_VFNMSUB231SS 1325
#define DZ_MN_VFNMSUBPD 1326
#define DZ_MN_VFNMSUBPS 1327
#define DZ_MN_VFNMSUBSD 1328
#define DZ_MN_VFNMSUBSS 1329
#define DZ_MN_VFPCLASSBF16 1330
#define DZ_MN_VFPCLASSPD 1331
#define DZ_MN_VFPCLASSPH 1332
#define DZ_MN_VFPCLASSPS 1333
#define DZ_MN_VFPCLASSSD 1334
#define DZ_MN_VFPCLASSSH 1335
#define DZ_MN_VFPCLASSSS 1336
#define DZ_MN_VFRCZPD 1337
#define DZ_MN_VFRCZPS 1338
#define DZ_MN_VFRCZSD 1339
#define DZ_MN_VFRCZSS 1340
#define DZ_MN_VGATHERDPD 1341
#define DZ_MN_VGATHERDPS 1342
#define DZ_MN_VGATHERPF0DPD 1343
#define DZ_MN_VGATHERPF0DPS 1344
#define DZ_MN_VGATHERPF0QPD 1345
#define DZ_MN_VGATHERPF0QPS 1346
#define DZ_MN_VGATHERPF1DPD 1347
#define DZ_MN_VGATHERPF1DPS 1348
#define DZ_MN_VGATHERPF1QPD 1349
#define DZ_MN_VGATHERPF1QPS 1350
#define DZ_MN_VGATHERQPD 1351
#define DZ_MN_VGATHERQPS 1352
#define DZ_MN_VGETEXPBF16 1353
#define DZ_MN_VGETEXPPD 1354
#define DZ_MN_VGETEXPPH 1355
#define DZ_MN_VGETEXPPS 1356
#define DZ_MN_VGETEXPSD 1357
#define DZ_MN_VGETEXPSH 1358
#define DZ_MN_VGETEXPSS 1359
#define DZ_MN_VGETMANTBF16 1360
#define DZ_MN_VGETMANTPD 1361
#define DZ_MN_VGETMANTPH 1362
#define DZ_MN_VGETMANTPS 1363
#define DZ_MN_VGETMANTSD 1364
#define DZ_MN_VGETMANTSH 1365
#define DZ_MN_VGETMANTSS 1366
#define DZ_MN_VGF2P8AFFINEINVQB 1367
#define DZ_MN_VGF2P8AFFINEQB 1368
#define DZ_MN_VGF2P8MULB 1369
#define DZ_MN_VHADDPD 1370
#define DZ_MN_VHADDPS 1371
#define DZ_MN_VHSUBPD 1372
#define DZ_MN_VHSUBPS 1373
#define DZ_MN_VINSERTF128 1374
#define DZ_MN_VINSERTF32X4 1375
#define DZ_MN_VINSERTF32X8 1376
#define DZ_MN_VINSERTF64X2 1377
#define DZ_MN_VINSERTF64X4 1378
#define DZ_MN_VINSERTI128 1379
#define DZ_MN_VINSERTI32X4 1380
#define DZ_MN_VINSERTI32X8 1381
#define DZ_MN_VINSERTI64X2 1382
#define DZ_MN_VINSERTI64X4 1383
#define DZ_MN_VINSERTPS 1384
#define DZ_MN_VLDDQU 1385
#define DZ_MN_VLDMXCSR 1386
#define DZ_MN_VMASKMOVDQU 1387
#define DZ_MN_VMASKMOVPD 1388
#define DZ_MN_VMASKMOVPS 1389
#define DZ_MN_VMAXBF16 1390
#define DZ_MN_VMAXPD 1391
#define DZ_MN_VMAXPH 1392
#define DZ_MN_VMAXPS 1393
#define DZ_MN_VMAXSD 1394
#define DZ_MN_VMAXSH 1395
#define DZ_MN_VMAXSS 1396
#define DZ_MN_VMCALL 1397
#define DZ_MN_VMCLEAR 1398
#define DZ_MN_VMFUNC 1399
#define DZ_MN_VMINBF16 1400
#define DZ_MN_VMINMAXBF16 1401
#define DZ_MN_VMINMAXPD 1402
#define DZ_MN_VMINMAXPH 1403
#define DZ_MN_VMINMAXPS 1404
#define DZ_MN_VMINMAXSD 1405
#define DZ_MN_VMINMAXSH 1406
#define DZ_MN_VMINMAXSS 1407
#define DZ_MN_VMINPD 1408
#define DZ_MN_VMINPH 1409
#define DZ_MN_VMINPS 1410
#define DZ_MN_VMINSD 1411
#define DZ_MN_VMINSH 1412
#define DZ_MN_VMINSS 1413
#define DZ_MN_VMLAUNCH 1414
#define DZ_MN_VMLOAD 1415
#define DZ_MN_VMMCALL 1416
#define DZ_MN_VMOVAPD 1417
#define DZ_MN_VMOVAPS 1418
#define DZ_MN_VMOVD 1419
#define DZ_MN_VMOVDDUP 1420
#define DZ_MN_VMOVDQA 1421
#define DZ_MN_VMOVDQA32 1422
#define DZ_MN_VMOVDQA64 1423
#define DZ_MN_VMOVDQU 1424
#define DZ_MN_VMOVDQU16 1425
#define DZ_MN_VMOVDQU32 1426
#define DZ_MN_VMOVDQU64 1427
#define DZ_MN_VMOVDQU8 1428
#define DZ_MN_VMOVHLPS 1429
#define DZ_MN_VMOVHPD 1430
#define DZ_MN_VMOVHPS 1431
#define DZ_MN_VMOVLHPS 1432
#define DZ_MN_VMOVLPD 1433
#define DZ_MN_VMOVLPS 1434
#define DZ_MN_VMOVMSKPD 1435
#define DZ_MN_VMOVMSKPS 1436
#define DZ_MN_VMOVNTDQ 1437
#define DZ_MN_VMOVNTDQA 1438
#define DZ_MN_VMOVNTPD 1439
#define DZ_MN_VMOVNTPS 1440
#define DZ_MN_VMOVQ 1441
#define DZ_MN_VMOVRSB 1442
#define DZ_MN_VMOVRSD 1443
#define DZ_MN_VMOVRSQ 1444
#define DZ_MN_VMOVRSW 1445
#define DZ_MN_VMOVSD 1446
#define DZ_MN_VMOVSH 1447
#define DZ_MN_VMOVSHDUP 1448
#define DZ_MN_VMOVSLDUP 1449
#define DZ_MN_VMOVSS 1450
#define DZ_MN_VMOVUPD 1451
#define DZ_MN_VMOVUPS 1452
#define DZ_MN_VMOVW 1453
#define DZ_MN_VMPSADBW 1454
#define DZ_MN_VMPTRLD 1455
#define DZ_MN_VMPTRST 1456
#define DZ_MN_VMREAD 1457
#define DZ_MN_VMRESUME 1458
#define DZ_MN_VMRUN 1459
#define DZ_MN_VMSAVE 1460
#define DZ_MN_VMULBF16 1461
#define DZ_MN_VMULPD 1462
#define DZ_MN_VMULPH 1463
#define DZ_MN_VMULPS 1464
#define DZ_MN_VMULSD 1465
#define DZ_MN_VMULSH 1466
#define DZ_MN_VMULSS 1467
#define DZ_MN_VMWRITE 1468
#define DZ_MN_VMXOFF 1469
#define DZ_MN_VMXON 1470
#define DZ_MN_VORPD 1471
#define DZ_MN_VORPS 1472
#define DZ_MN_VP2INTERSECTD 1473
#define DZ_MN_VP2INTERSECTQ 1474
#define DZ_MN_VP4DPWSSD 1475
#define DZ_MN_VP4DPWSSDS 1476
#define DZ_MN_VPABSB 1477
#define DZ_MN_VPABSD 1478
#define DZ_MN_VPABSQ 1479
#define DZ_MN_VPABSW 1480
#define DZ_MN_VPACKSSDW 1481
#define DZ_MN_VPACKSSWB 1482
#define DZ_MN_VPACKUSDW 1483
#define DZ_MN_VPACKUSWB 1484
#define DZ_MN_VPADDB 1485
#define DZ_MN_VPADDD 1486
#define DZ_MN_VPADDQ 1487
#define DZ_MN_VPADDSB 1488
#define DZ_MN_VPADDSW 1489
#define DZ_MN_VPADDUSB 1490
#define DZ_MN_VPADDUSW 1491
#define DZ_MN_VPADDW 1492
#define DZ_MN_VPALIGNR 1493
#define DZ_MN_VPAND 1494
#define DZ_MN_VPANDD 1495
#define DZ_MN_VPANDN 1496
#define DZ_MN_VPANDND 1497
#define DZ_MN_VPANDNQ 1498
#define DZ_MN_VPANDQ 1499
#define DZ_MN_VPAVGB 1500
#define DZ_MN_VPAVGW 1501
#define DZ_MN_VPBLENDD 1502
#define DZ_MN_VPBLENDMB 1503
#define DZ_MN_VPBLENDMD 1504
#define DZ_MN_VPBLENDMQ 1505
#define DZ_MN_VPBLENDMW 1506
#define DZ_MN_VPBLENDVB 1507
#define DZ_MN_VPBLENDW 1508
#define DZ_MN_VPBROADCASTB 1509
#define DZ_MN_VPBROADCASTD 1510
#define DZ_MN_VPBROADCASTMB2Q 1511
#define DZ_MN_VPBROADCASTMW2D 1512
#define DZ_MN_VPBROADCASTQ 1513
#define DZ_MN_VPBROADCASTW 1514
#define DZ_MN_VPCLMULQDQ 1515
#define DZ_MN_VPCMOV 1516
#define DZ_MN_VPCMPB 1517
#define DZ_MN_VPCMPD 1518
#define DZ_MN_VPCMPEQB 1519
#define DZ_MN_VPCMPEQD 1520
#define DZ_MN_VPCMPEQQ 1521
#define DZ_MN_VPCMPEQW 1522
#define DZ_MN_VPCMPESTRI 1523
#define DZ_MN_VPCMPESTRI64 1524
#define DZ_MN_VPCMPESTRM 1525
#define DZ_MN_VPCMPESTRM64 1526
#define DZ_MN_VPCMPGTB 1527
#define DZ_MN_VPCMPGTD 1528
#define DZ_MN_VPCMPGTQ 1529
#define DZ_MN_VPCMPGTW 1530
#define DZ_MN_VPCMPISTRI 1531
#define DZ_MN_VPCMPISTRI64 1532
#define DZ_MN_VPCMPISTRM 1533
#define DZ_MN_VPCMPQ 1534
#define DZ_MN_VPCMPUB 1535
#define DZ_MN_VPCMPUD 1536
#define DZ_MN_VPCMPUQ 1537
#define DZ_MN_VPCMPUW 1538
#define DZ_MN_VPCMPW 1539
#define DZ_MN_VPCOMB 1540
#define DZ_MN_VPCOMD 1541
#define DZ_MN_VPCOMPRESSB 1542
#define DZ_MN_VPCOMPRESSD 1543
#define DZ_MN_VPCOMPRESSQ 1544
#define DZ_MN_VPCOMPRESSW 1545
#define DZ_MN_VPCOMQ 1546
#define DZ_MN_VPCOMUB 1547
#define DZ_MN_VPCOMUD 1548
#define DZ_MN_VPCOMUQ 1549
#define DZ_MN_VPCOMUW 1550
#define DZ_MN_VPCOMW 1551
#define DZ_MN_VPCONFLICTD 1552
#define DZ_MN_VPCONFLICTQ 1553
#define DZ_MN_VPDPBSSD 1554
#define DZ_MN_VPDPBSSDS 1555
#define DZ_MN_VPDPBSUD 1556
#define DZ_MN_VPDPBSUDS 1557
#define DZ_MN_VPDPBUSD 1558
#define DZ_MN_VPDPBUSDS 1559
#define DZ_MN_VPDPBUUD 1560
#define DZ_MN_VPDPBUUDS 1561
#define DZ_MN_VPDPWSSD 1562
#define DZ_MN_VPDPWSSDS 1563
#define DZ_MN_VPDPWSUD 1564
#define DZ_MN_VPDPWSUDS 1565
#define DZ_MN_VPDPWUSD 1566
#define DZ_MN_VPDPWUSDS 1567
#define DZ_MN_VPDPWUUD 1568
#define DZ_MN_VPDPWUUDS 1569
#define DZ_MN_VPERM2F128 1570
#define DZ_MN_VPERM2I128 1571
#define DZ_MN_VPERMB 1572
#define DZ_MN_VPERMD 1573
#define DZ_MN_VPERMI2B 1574
#define DZ_MN_VPERMI2D 1575
#define DZ_MN_VPERMI2PD 1576
#define DZ_MN_VPERMI2PS 1577
#define DZ_MN_VPERMI2Q 1578
#define DZ_MN_VPERMI2W 1579
#define DZ_MN_VPERMIL2PD 1580
#define DZ_MN_VPERMIL2PS 1581
#define DZ_MN_VPERMILPD 1582
#define DZ_MN_VPERMILPS 1583
#define DZ_MN_VPERMPD 1584
#define DZ_MN_VPERMPS 1585
#define DZ_MN_VPERMQ 1586
#define DZ_MN_VPERMT2B 1587
#define DZ_MN_VPERMT2D 1588
#define DZ_MN_VPERMT2PD 1589
#define DZ_MN_VPERMT2PS 1590
#define DZ_MN_VPERMT2Q 1591
#define DZ_MN_VPERMT2W 1592
#define DZ_MN_VPERMW 1593
#define DZ_MN_VPEXPANDB 1594
#define DZ_MN_VPEXPANDD 1595
#define DZ_MN_VPEXPANDQ 1596
#define DZ_MN_VPEXPANDW 1597
#define DZ_MN_VPEXTRB 1598
#define DZ_MN_VPEXTRD 1599
#define DZ_MN_VPEXTRQ 1600
#define DZ_MN_VPEXTRW 1601
#define DZ_MN_VPEXTRW_C5 1602
#define DZ_MN_VPGATHERDD 1603
#define DZ_MN_VPGATHERDQ 1604
#define DZ_MN_VPGATHERQD 1605
#define DZ_MN_VPGATHERQQ 1606
#define DZ_MN_VPHADDBD 1607
#define DZ_MN_VPHADDBQ 1608
#define DZ_MN_VPHADDBW 1609
#define DZ_MN_VPHADDD 1610
#define DZ_MN_VPHADDDQ 1611
#define DZ_MN_VPHADDSW 1612
#define DZ_MN_VPHADDUBD 1613
#define DZ_MN_VPHADDUBQ 1614
#define DZ_MN_VPHADDUBW 1615
#define DZ_MN_VPHADDUDQ 1616
#define DZ_MN_VPHADDUWD 1617
#define DZ_MN_VPHADDUWQ 1618
#define DZ_MN_VPHADDW 1619
#define DZ_MN_VPHADDWD 1620
#define DZ_MN_VPHADDWQ 1621
#define DZ_MN_VPHMINPOSUW 1622
#define DZ_MN_VPHSUBBW 1623
#define DZ_MN_VPHSUBD 1624
#define DZ_MN_VPHSUBDQ 1625
#define DZ_MN_VPHSUBSW 1626
#define DZ_MN_VPHSUBW 1627
#define DZ_MN_VPHSUBWD 1628
#define DZ_MN_VPINSRB 1629
#define DZ_MN_VPINSRD 1630
#define DZ_MN_VPINSRQ 1631
#define DZ_MN_VPINSRW 1632
#define DZ_MN_VPINTERLEAVEHB 1633
#define DZ_MN_VPINTERLEAVEHW 1634
#define DZ_MN_VPINTERLEAVELB 1635
#define DZ_MN_VPINTERLEAVELW 1636
#define DZ_MN_VPLZCNTD 1637
#define DZ_MN_VPLZCNTQ 1638
#define DZ_MN_VPMACSDD 1639
#define DZ_MN_VPMACSDQH 1640
#define DZ_MN_VPMACSDQL 1641
#define DZ_MN_VPMACSSDD 1642
#define DZ_MN_VPMACSSDQH 1643
#define DZ_MN_VPMACSSDQL 1644
#define DZ_MN_VPMACSSWD 1645
#define DZ_MN_VPMACSSWW 1646
#define DZ_MN_VPMACSWD 1647
#define DZ_MN_VPMACSWW 1648
#define DZ_MN_VPMADCSSWD 1649
#define DZ_MN_VPMADCSWD 1650
#define DZ_MN_VPMADD52HUQ 1651
#define DZ_MN_VPMADD52LUQ 1652
#define DZ_MN_VPMADDUBSW 1653
#define DZ_MN_VPMADDWD 1654
#define DZ_MN_VPMASKMOVD 1655
#define DZ_MN_VPMASKMOVQ 1656
#define DZ_MN_VPMAXSB 1657
#define DZ_MN_VPMAXSD 1658
#define DZ_MN_VPMAXSQ 1659
#define DZ_MN_VPMAXSW 1660
#define DZ_MN_VPMAXUB 1661
#define DZ_MN_VPMAXUD 1662
#define DZ_MN_VPMAXUQ 1663
#define DZ_MN_VPMAXUW 1664
#define DZ_MN_VPMINSB 1665
#define DZ_MN_VPMINSD 1666
#define DZ_MN_VPMINSQ 1667
#define DZ_MN_VPMINSW 1668
#define DZ_MN_VPMINUB 1669
#define DZ_MN_VPMINUD 1670
#define DZ_MN_VPMINUQ 1671
#define DZ_MN_VPMINUW 1672
#define DZ_MN_VPMLDSABFLYDQ 1673
#define DZ_MN_VPMOVB2M 1674
#define DZ_MN_VPMOVD2M 1675
#define DZ_MN_VPMOVDB 1676
#define DZ_MN_VPMOVDW 1677
#define DZ_MN_VPMOVM2B 1678
#define DZ_MN_VPMOVM2D 1679
#define DZ_MN_VPMOVM2Q 1680
#define DZ_MN_VPMOVM2W 1681
#define DZ_MN_VPMOVMSKB 1682
#define DZ_MN_VPMOVQ2M 1683
#define DZ_MN_VPMOVQB 1684
#define DZ_MN_VPMOVQD 1685
#define DZ_MN_VPMOVQW 1686
#define DZ_MN_VPMOVSDB 1687
#define DZ_MN_VPMOVSDW 1688
#define DZ_MN_VPMOVSQB 1689
#define DZ_MN_VPMOVSQD 1690
#define DZ_MN_VPMOVSQW 1691
#define DZ_MN_VPMOVSSDB 1692
#define DZ_MN_VPMOVSWB 1693
#define DZ_MN_VPMOVSXBD 1694
#define DZ_MN_VPMOVSXBQ 1695
#define DZ_MN_VPMOVSXBW 1696
#define DZ_MN_VPMOVSXDQ 1697
#define DZ_MN_VPMOVSXWD 1698
#define DZ_MN_VPMOVSXWQ 1699
#define DZ_MN_VPMOVUSDB 1700
#define DZ_MN_VPMOVUSDW 1701
#define DZ_MN_VPMOVUSQB 1702
#define DZ_MN_VPMOVUSQD 1703
#define DZ_MN_VPMOVUSQW 1704
#define DZ_MN_VPMOVUSWB 1705
#define DZ_MN_VPMOVW2M 1706
#define DZ_MN_VPMOVWB 1707
#define DZ_MN_VPMOVZXBD 1708
#define DZ_MN_VPMOVZXBQ 1709
#define DZ_MN_VPMOVZXBW 1710
#define DZ_MN_VPMOVZXDQ 1711
#define DZ_MN_VPMOVZXWD 1712
#define DZ_MN_VPMOVZXWQ 1713
#define DZ_MN_VPMULDQ 1714
#define DZ_MN_VPMULHRSW 1715
#define DZ_MN_VPMULHUW 1716
#define DZ_MN_VPMULHW 1717
#define DZ_MN_VPMULLD 1718
#define DZ_MN_VPMULLQ 1719
#define DZ_MN_VPMULLW 1720
#define DZ_MN_VPMULTISHIFTQB 1721
#define DZ_MN_VPMULUDQ 1722
#define DZ_MN_VPOPCNTB 1723
#define DZ_MN_VPOPCNTD 1724
#define DZ_MN_VPOPCNTQ 1725
#define DZ_MN_VPOPCNTW 1726
#define DZ_MN_VPOR 1727
#define DZ_MN_VPORD 1728
#define DZ_MN_VPORQ 1729
#define DZ_MN_VPPERM 1730
#define DZ_MN_VPROLD 1731
#define DZ_MN_VPROLQ 1732
#define DZ_MN_VPROLVD 1733
#define DZ_MN_VPROLVQ 1734
#define DZ_MN_VPRORD 1735
#define DZ_MN_VPRORQ 1736
#define DZ_MN_VPRORVD 1737
#define DZ_MN_VPRORVQ 1738
#define DZ_MN_VPROTB 1739
#define DZ_MN_VPROTD 1740
#define DZ_MN_VPROTQ 1741
#define DZ_MN_VPROTW 1742
#define DZ_MN_VPSADBW 1743
#define DZ_MN_VPSCATTERDD 1744
#define DZ_MN_VPSCATTERDQ 1745
#define DZ_MN_VPSCATTERQD 1746
#define DZ_MN_VPSCATTERQQ 1747
#define DZ_MN_VPSHAB 1748
#define DZ_MN_VPSHAD 1749
#define DZ_MN_VPSHAQ 1750
#define DZ_MN_VPSHAW 1751
#define DZ_MN_VPSHLB 1752
#define DZ_MN_VPSHLD 1753
#define DZ_MN_VPSHLDD 1754
#define DZ_MN_VPSHLDQ 1755
#define DZ_MN_VPSHLDVD 1756
#define DZ_MN_VPSHLDVQ 1757
#define DZ_MN_VPSHLDVW 1758
#define DZ_MN_VPSHLDW 1759
#define DZ_MN_VPSHLQ 1760
#define DZ_MN_VPSHLW 1761
#define DZ_MN_VPSHRDD 1762
#define DZ_MN_VPSHRDQ 1763
#define DZ_MN_VPSHRDVD 1764
#define DZ_MN_VPSHRDVQ 1765
#define DZ_MN_VPSHRDVW 1766
#define DZ_MN_VPSHRDW 1767
#define DZ_MN_VPSHUFB 1768
#define DZ_MN_VPSHUFBITQMB 1769
#define DZ_MN_VPSHUFD 1770
#define DZ_MN_VPSHUFHW 1771
#define DZ_MN_VPSHUFLW 1772
#define DZ_MN_VPSIGNB 1773
#define DZ_MN_VPSIGND 1774
#define DZ_MN_VPSIGNW 1775
#define DZ_MN_VPSLLD 1776
#define DZ_MN_VPSLLDQ 1777
#define DZ_MN_VPSLLQ 1778
#define DZ_MN_VPSLLVD 1779
#define DZ_MN_VPSLLVQ 1780
#define DZ_MN_VPSLLVW 1781
#define DZ_MN_VPSLLW 1782
#define DZ_MN_VPSRAD 1783
#define DZ_MN_VPSRAQ 1784
#define DZ_MN_VPSRAVD 1785
#define DZ_MN_VPSRAVQ 1786
#define DZ_MN_VPSRAVW 1787
#define DZ_MN_VPSRAW 1788
#define DZ_MN_VPSRLD 1789
#define DZ_MN_VPSRLDQ 1790
#define DZ_MN_VPSRLQ 1791
#define DZ_MN_VPSRLVD 1792
#define DZ_MN_VPSRLVQ 1793
#define DZ_MN_VPSRLVW 1794
#define DZ_MN_VPSRLW 1795
#define DZ_MN_VPSUBB 1796
#define DZ_MN_VPSUBD 1797
#define DZ_MN_VPSUBQ 1798
#define DZ_MN_VPSUBSB 1799
#define DZ_MN_VPSUBSW 1800
#define DZ_MN_VPSUBUSB 1801
#define DZ_MN_VPSUBUSW 1802
#define DZ_MN_VPSUBW 1803
#define DZ_MN_VPTERNLOGD 1804
#define DZ_MN_VPTERNLOGQ 1805
#define DZ_MN_VPTEST 1806
#define DZ_MN_VPTESTMB 1807
#define DZ_MN_VPTESTMD 1808
#define DZ_MN_VPTESTMQ 1809
#define DZ_MN_VPTESTMW 1810
#define DZ_MN_VPTESTNMB 1811
#define DZ_MN_VPTESTNMD 1812
#define DZ_MN_VPTESTNMQ 1813
#define DZ_MN_VPTESTNMW 1814
#define DZ_MN_VPUNPCKHBW 1815
#define DZ_MN_VPUNPCKHDQ 1816
#define DZ_MN_VPUNPCKHQDQ 1817
#define DZ_MN_VPUNPCKHWD 1818
#define DZ_MN_VPUNPCKLBW 1819
#define DZ_MN_VPUNPCKLDQ 1820
#define DZ_MN_VPUNPCKLQDQ 1821
#define DZ_MN_VPUNPCKLWD 1822
#define DZ_MN_VPXOR 1823
#define DZ_MN_VPXORD 1824
#define DZ_MN_VPXORQ 1825
#define DZ_MN_VRANGEPD 1826
#define DZ_MN_VRANGEPS 1827
#define DZ_MN_VRANGESD 1828
#define DZ_MN_VRANGESS 1829
#define DZ_MN_VRCP14PD 1830
#define DZ_MN_VRCP14PS 1831
#define DZ_MN_VRCP14SD 1832
#define DZ_MN_VRCP14SS 1833
#define DZ_MN_VRCP28PD 1834
#define DZ_MN_VRCP28PS 1835
#define DZ_MN_VRCP28SD 1836
#define DZ_MN_VRCP28SS 1837
#define DZ_MN_VRCPBF16 1838
#define DZ_MN_VRCPPH 1839
#define DZ_MN_VRCPPS 1840
#define DZ_MN_VRCPSH 1841
#define DZ_MN_VRCPSS 1842
#define DZ_MN_VREDUCEBF16 1843
#define DZ_MN_VREDUCEPD 1844
#define DZ_MN_VREDUCEPH 1845
#define DZ_MN_VREDUCEPS 1846
#define DZ_MN_VREDUCESD 1847
#define DZ_MN_VREDUCESH 1848
#define DZ_MN_VREDUCESS 1849
#define DZ_MN_VRNDSCALEBF16 1850
#define DZ_MN_VRNDSCALEPD 1851
#define DZ_MN_VRNDSCALEPH 1852
#define DZ_MN_VRNDSCALEPS 1853
#define DZ_MN_VRNDSCALESD 1854
#define DZ_MN_VRNDSCALESH 1855
#define DZ_MN_VRNDSCALESS 1856
#define DZ_MN_VROUNDPD 1857
#define DZ_MN_VROUNDPS 1858
#define DZ_MN_VROUNDSD 1859
#define DZ_MN_VROUNDSS 1860
#define DZ_MN_VRSQRT14PD 1861
#define DZ_MN_VRSQRT14PS 1862
#define DZ_MN_VRSQRT14SD 1863
#define DZ_MN_VRSQRT14SS 1864
#define DZ_MN_VRSQRT28PD 1865
#define DZ_MN_VRSQRT28PS 1866
#define DZ_MN_VRSQRT28SD 1867
#define DZ_MN_VRSQRT28SS 1868
#define DZ_MN_VRSQRTBF16 1869
#define DZ_MN_VRSQRTPH 1870
#define DZ_MN_VRSQRTPS 1871
#define DZ_MN_VRSQRTSH 1872
#define DZ_MN_VRSQRTSS 1873
#define DZ_MN_VSCALEFBF16 1874
#define DZ_MN_VSCALEFPD 1875
#define DZ_MN_VSCALEFPH 1876
#define DZ_MN_VSCALEFPS 1877
#define DZ_MN_VSCALEFSD 1878
#define DZ_MN_VSCALEFSH 1879
#define DZ_MN_VSCALEFSS 1880
#define DZ_MN_VSCATTERDPD 1881
#define DZ_MN_VSCATTERDPS 1882
#define DZ_MN_VSCATTERPF0DPD 1883
#define DZ_MN_VSCATTERPF0DPS 1884
#define DZ_MN_VSCATTERPF0QPD 1885
#define DZ_MN_VSCATTERPF0QPS 1886
#define DZ_MN_VSCATTERPF1DPD 1887
#define DZ_MN_VSCATTERPF1DPS 1888
#define DZ_MN_VSCATTERPF1QPD 1889
#define DZ_MN_VSCATTERPF1QPS 1890
#define DZ_MN_VSCATTERQPD 1891
#define DZ_MN_VSCATTERQPS 1892
#define DZ_MN_VSHA512MSG1 1893
#define DZ_MN_VSHA512MSG2 1894
#define DZ_MN_VSHA512RNDS2 1895
#define DZ_MN_VSHUFF32X4 1896
#define DZ_MN_VSHUFF64X2 1897
#define DZ_MN_VSHUFI32X4 1898
#define DZ_MN_VSHUFI64X2 1899
#define DZ_MN_VSHUFPD 1900
#define DZ_MN_VSHUFPS 1901
#define DZ_MN_VSM3MSG1 1902
#define DZ_MN_VSM3MSG2 1903
#define DZ_MN_VSM3RNDS2 1904
#define DZ_MN_VSM4KEY4 1905
#define DZ_MN_VSM4RNDS4 1906
#define DZ_MN_VSQRTBF16 1907
#define DZ_MN_VSQRTPD 1908
#define DZ_MN_VSQRTPH 1909
#define DZ_MN_VSQRTPS 1910
#define DZ_MN_VSQRTSD 1911
#define DZ_MN_VSQRTSH 1912
#define DZ_MN_VSQRTSS 1913
#define DZ_MN_VSTMXCSR 1914
#define DZ_MN_VSUBBF16 1915
#define DZ_MN_VSUBPD 1916
#define DZ_MN_VSUBPH 1917
#define DZ_MN_VSUBPS 1918
#define DZ_MN_VSUBSD 1919
#define DZ_MN_VSUBSH 1920
#define DZ_MN_VSUBSS 1921
#define DZ_MN_VTESTPD 1922
#define DZ_MN_VTESTPS 1923
#define DZ_MN_VUCOMISD 1924
#define DZ_MN_VUCOMISH 1925
#define DZ_MN_VUCOMISS 1926
#define DZ_MN_VUCOMXSD 1927
#define DZ_MN_VUCOMXSH 1928
#define DZ_MN_VUCOMXSS 1929
#define DZ_MN_VUNPACKB 1930
#define DZ_MN_VUNPCKHPD 1931
#define DZ_MN_VUNPCKHPS 1932
#define DZ_MN_VUNPCKLPD 1933
#define DZ_MN_VUNPCKLPS 1934
#define DZ_MN_VXORPD 1935
#define DZ_MN_VXORPS 1936
#define DZ_MN_VZEROALL 1937
#define DZ_MN_VZEROUPPER 1938
#define DZ_MN_WBINVD 1939
#define DZ_MN_WBNOINVD 1940
#define DZ_MN_WRFSBASE 1941
#define DZ_MN_WRGSBASE 1942
#define DZ_MN_WRMSR 1943
#define DZ_MN_WRMSRLIST 1944
#define DZ_MN_WRMSRNS 1945
#define DZ_MN_WRPKRU 1946
#define DZ_MN_WRSSD 1947
#define DZ_MN_WRSSQ 1948
#define DZ_MN_WRUSSD 1949
#define DZ_MN_WRUSSQ 1950
#define DZ_MN_XABORT 1951
#define DZ_MN_XADD 1952
#define DZ_MN_XBEGIN 1953
#define DZ_MN_XCHG 1954
#define DZ_MN_XEND 1955
#define DZ_MN_XGETBV 1956
#define DZ_MN_XLAT 1957
#define DZ_MN_XOR 1958
#define DZ_MN_XORPD 1959
#define DZ_MN_XORPS 1960
#define DZ_MN_XRESLDTRK 1961
#define DZ_MN_XRSTOR 1962
#define DZ_MN_XRSTOR64 1963
#define DZ_MN_XRSTORS 1964
#define DZ_MN_XRSTORS64 1965
#define DZ_MN_XSAVE 1966
#define DZ_MN_XSAVE64 1967
#define DZ_MN_XSAVEC 1968
#define DZ_MN_XSAVEC64 1969
#define DZ_MN_XSAVEOPT 1970
#define DZ_MN_XSAVEOPT64 1971
#define DZ_MN_XSAVES 1972
#define DZ_MN_XSAVES64 1973
#define DZ_MN_XSETBV 1974
#define DZ_MN_XSTORE 1975
#define DZ_MN_XSUSLDTRK 1976
#define DZ_MN_XTEST 1977

/* aliases */
#define DZ_MN_CMOVA DZ_MN_CMOVNBE
#define DZ_MN_CMOVAE DZ_MN_CMOVNB
#define DZ_MN_CMOVC DZ_MN_CMOVB
#define DZ_MN_CMOVE DZ_MN_CMOVZ
#define DZ_MN_CMOVG DZ_MN_CMOVNLE
#define DZ_MN_CMOVGE DZ_MN_CMOVNL
#define DZ_MN_CMOVNE DZ_MN_CMOVNZ
#define DZ_MN_JA DZ_MN_JNBE
#define DZ_MN_JAE DZ_MN_JNB
#define DZ_MN_JC DZ_MN_JB
#define DZ_MN_JE DZ_MN_JZ
#define DZ_MN_JG DZ_MN_JNLE
#define DZ_MN_JGE DZ_MN_JNL
#define DZ_MN_JNA DZ_MN_JBE
#define DZ_MN_JNAE DZ_MN_JB
#define DZ_MN_JNC DZ_MN_JNB
#define DZ_MN_JNE DZ_MN_JNZ
#define DZ_MN_JNG DZ_MN_JLE
#define DZ_MN_JNGE DZ_MN_JL
#define DZ_MN_JPE DZ_MN_JP
#define DZ_MN_JPO DZ_MN_JNP
#define DZ_MN_SETA DZ_MN_SETNBE
#define DZ_MN_SETAE DZ_MN_SETNB
#define DZ_MN_SETC DZ_MN_SETB
#define DZ_MN_SETE DZ_MN_SETZ
#define DZ_MN_SETG DZ_MN_SETNLE
#define DZ_MN_SETGE DZ_MN_SETNL
#define DZ_MN_SETNE DZ_MN_SETNZ
/* DZ_IDS_END */

/* ------------------------------------------------------------ constructors */

DZ__AINLINE struct dz_op dz__op(dz_u32 kind, dz_u32 size, dz_u32 attr,
                                dz_u32 reg, dz_u32 index, dz_i64 val)
{
	DZ__UNINIT struct dz_op o;
	dz_u32 z = 0;

	/*
	 * z is a zero the optimiser cannot see through.  Without it an operand
	 * that is mostly zero bytes is built with a memset call on some targets
	 * (seen: riscv32 at -Os), and this code is inlined into the caller, so
	 * the library's own attributes cannot prevent that.
	 */
	DZ__OPAQUE(z);
	o.kind  = (dz_u8)kind;
	o.size  = (dz_u8)(size | z);
	o.acc   = (dz_u8)z;
	o.attr  = (dz_u8)(attr | z);
	o.reg   = (dz_u16)(reg | z);
	o.index = (dz_u16)(index | z);
	o.val   = val | (dz_i64)z;
	return o;
}

DZ__AINLINE struct dz_op dz_reg(dz_u32 id)
{
	/* kind is 0 for DZ_R_NONE, 1 otherwise */
	return dz__op((dz_u32)(id != 0), 0, 0, id, 0, 0);
}

DZ__AINLINE struct dz_op dz_imm(dz_i64 v)
{
	return dz__op(DZ_OP_IMM, 0, 0, 0, 0, v);
}

DZ__AINLINE struct dz_op dz_mem(dz_u32 size, struct dz_op base, struct dz_op index,
                                dz_u32 scale, dz_i32 disp)
{
	/* log2 for 1, 2, 4, 8 without a table: (s >> 1) - (s >> 3) */
	return dz__op(DZ_OP_MEM, size, ((scale >> 1) - (scale >> 3)) & DZ_OA_SCALE,
	              base.reg, index.reg, (dz_i64)disp);
}

DZ__AINLINE struct dz_op dz_ptr(dz_u32 size, struct dz_op base, dz_i32 disp)
{
	return dz__op(DZ_OP_MEM, size, 0, base.reg, DZ_R_NONE, (dz_i64)disp);
}

DZ__AINLINE struct dz_op dz_mem_rip(dz_u32 size, dz_u64 addr)
{
	return dz__op(DZ_OP_MEM, size, 0, (DZ_RC_IP << 8), DZ_R_NONE, (dz_i64)addr);
}

DZ__AINLINE struct dz_op dz_mem_lbl(dz_u32 size, int label)
{
	return dz__op(DZ_OP_MEMLBL, size, 0, (DZ_RC_IP << 8), DZ_R_NONE, (dz_i64)label);
}

DZ__AINLINE struct dz_op dz_to(dz_u64 addr)
{
	return dz__op(DZ_OP_REL, 0, 0, 0, 0, (dz_i64)addr);
}

DZ__AINLINE struct dz_op dz_lbl(int label)
{
	return dz__op(DZ_OP_LBL, 0, 0, 0, 0, (dz_i64)label);
}

DZ__AINLINE struct dz_op dz_far(dz_u32 sel, dz_u32 off)
{
	return dz__op(DZ_OP_FAR, 0, 0, 0, 0, (dz_i64)((dz_u64)off | (dz_u64)sel << 32));
}

DZ__AINLINE struct dz_op dz_seg(struct dz_op mem, struct dz_op seg)
{
	/* segment register numbers 0..5 -> field values 1..6 at bits 4:2 */
	mem.attr = (dz_u8)((mem.attr & ~DZ_OA_SEG) | ((((dz_u32)seg.reg & 7) + 1) << 2));
	return mem;
}

DZ__AINLINE struct dz_op dz_bcst(struct dz_op mem)
{
	mem.attr |= DZ_OA_BCST;
	return mem;
}

DZ__AINLINE struct dz_op dz_a32(struct dz_op mem)
{
	mem.attr |= DZ_OA_A32;
	return mem;
}

#define DZ_NONE dz_reg(DZ_R_NONE)

/* ------------------------------------------------------------------ decode */

DZ_API int    dz_len(const void *buf, dz_usize avail, dz_u32 mode);
DZ_API int    dz_decode(struct dz_insn *insn, const void *buf, dz_usize avail, dz_u32 mode);
DZ_API int    dz_ops(const struct dz_insn *insn, struct dz_op *ops, dz_u32 max_ops);
DZ_API void   dz_detail(const struct dz_insn *insn, struct dz_info *info);
DZ_API dz_u64 dz_target(const struct dz_insn *insn, dz_u64 addr);
DZ_API dz_u32 dz_mods(const struct dz_insn *insn);

/* ------------------------------------------------------------------ format */

DZ_API int dz_format(char *dst, dz_usize cap, const struct dz_insn *insn, dz_u64 addr, dz_u32 fmt);
DZ_API int dz_mnem_name(dz_u32 mnem, char *dst, dz_usize cap);
DZ_API int dz_reg_name(dz_u32 reg, char *dst, dz_usize cap);
#ifdef DZ_CFG_NAME_LOOKUP
DZ_API int dz_mnem_find(const char *name, dz_usize len);
#endif

/* ------------------------------------------------------------------ encode */

DZ_API int dz_enc_ops(void *dst, dz_usize cap, dz_u32 mode, dz_u64 addr, dz_u32 mn,
                      const struct dz_op *ops, dz_u32 nops);
DZ_API int dz_find_form(dz_u32 mode, dz_u32 mn, const struct dz_op *ops, dz_u32 nops);
DZ_API int dz_enc_form(void *dst, dz_usize cap, dz_u32 mode, dz_u64 addr, dz_u32 form,
                       dz_u32 mn, const struct dz_op *ops, dz_u32 nops);
DZ_API int dz_nop(void *dst, dz_usize n, dz_u32 mode);

/* ----------------------------------------------------------------- emitter */

DZ_API void   dz_asm_init(struct dz_asm *a, dz_u32 mode, void *buf, dz_u32 cap);
DZ_API void   dz_asm_labels(struct dz_asm *a, struct dz_label *lbl, dz_u32 nlbl,
                            struct dz_fixup *fix, dz_u32 nfix);
DZ_API void   dz_asm_org(struct dz_asm *a, dz_u64 addr);
DZ_API int    dz_new_label(struct dz_asm *a);
DZ_API int    dz_bind(struct dz_asm *a, int label);
DZ_API int    dz_emit_ops(struct dz_asm *a, dz_u32 mn, const struct dz_op *ops, dz_u32 nops);
DZ_API int    dz_emit_form(struct dz_asm *a, dz_u32 form, dz_u32 mn,
                           const struct dz_op *ops, dz_u32 nops);
DZ_API int    dz_align(struct dz_asm *a, dz_u32 align);
DZ_API int    dz_db(struct dz_asm *a, const void *data, dz_u32 n);
DZ_API dz_u32 dz_asm_pos(const struct dz_asm *a);
DZ_API dz_i64 dz_label_off(const struct dz_asm *a, int label);
DZ_API int    dz_asm_relax(struct dz_asm *a);
DZ_API int    dz_asm_end(struct dz_asm *a);

/* ------------------------------------------------------ relocation, patching */

DZ_API int dz_reloc(void *dst, dz_usize cap, dz_u64 dst_addr,
                    const void *src, dz_usize avail, dz_u64 src_addr,
                    dz_u32 mode, dz_u32 min_bytes, dz_u32 *src_used);
DZ_API int dz_jmp_to(void *dst, dz_usize cap, dz_u32 mode, dz_u64 addr, dz_u64 target);
DZ_API int dz_retarget(void *code, dz_usize avail, dz_u32 mode, dz_u64 addr, dz_u64 target);

/* --------------------------------------------------------------- utilities */

DZ_API dz_u32 dz_version(void);
#ifdef DZ_CFG_SELFTEST
DZ_API int    dz_selftest(void);
#endif

/* ------------------------------------------- dz_enc / dz_emit (0..5 operands)
 *
 * No <stdarg.h> and no padding: the macro counts its arguments (mnemonic plus
 * operands, 1..6) and pastes the count onto the helper name, so each call
 * expands to a helper of exactly that arity.  Nothing but the operands that
 * exist is ever stored, which keeps the compiler from merging pad stores into
 * a memset call.
 */
#define DZ__X(x) x
#define DZ__CAT_(a, b) a##b
#define DZ__CAT(a, b) DZ__CAT_(a, b)
#define DZ__NARG_(a, b, c, d, e, f, n, ...) n
#define DZ__NARG(...) DZ__X(DZ__NARG_(__VA_ARGS__, 6, 5, 4, 3, 2, 1, 0))

#define DZ__E_HEAD void *dst, dz_usize cap, dz_u32 mode, dz_u64 addr, dz_u32 mn
#define DZ__E_CALL(n) dz_enc_ops(dst, cap, mode, addr, mn, v, n)
#define DZ__M_HEAD struct dz_asm *as, dz_u32 mn
#define DZ__M_CALL(n) dz_emit_ops(as, mn, v, n)
#define DZ__V(n) DZ__UNINIT struct dz_op v[n]

DZ__AINLINE int dz__e1(DZ__E_HEAD)
{
	return dz_enc_ops(dst, cap, mode, addr, mn, (const struct dz_op *)0, 0);
}
DZ__AINLINE int dz__e2(DZ__E_HEAD, struct dz_op a)
{
	DZ__V(1); v[0] = a; return DZ__E_CALL(1);
}
DZ__AINLINE int dz__e3(DZ__E_HEAD, struct dz_op a, struct dz_op b)
{
	DZ__V(2); v[0] = a; v[1] = b; return DZ__E_CALL(2);
}
DZ__AINLINE int dz__e4(DZ__E_HEAD, struct dz_op a, struct dz_op b, struct dz_op c)
{
	DZ__V(3); v[0] = a; v[1] = b; v[2] = c; return DZ__E_CALL(3);
}
DZ__AINLINE int dz__e5(DZ__E_HEAD, struct dz_op a, struct dz_op b, struct dz_op c,
                       struct dz_op d)
{
	DZ__V(4); v[0] = a; v[1] = b; v[2] = c; v[3] = d; return DZ__E_CALL(4);
}
DZ__AINLINE int dz__e6(DZ__E_HEAD, struct dz_op a, struct dz_op b, struct dz_op c,
                       struct dz_op d, struct dz_op e)
{
	DZ__V(5); v[0] = a; v[1] = b; v[2] = c; v[3] = d; v[4] = e; return DZ__E_CALL(5);
}

DZ__AINLINE int dz__m1(DZ__M_HEAD)
{
	return dz_emit_ops(as, mn, (const struct dz_op *)0, 0);
}
DZ__AINLINE int dz__m2(DZ__M_HEAD, struct dz_op a)
{
	DZ__V(1); v[0] = a; return DZ__M_CALL(1);
}
DZ__AINLINE int dz__m3(DZ__M_HEAD, struct dz_op a, struct dz_op b)
{
	DZ__V(2); v[0] = a; v[1] = b; return DZ__M_CALL(2);
}
DZ__AINLINE int dz__m4(DZ__M_HEAD, struct dz_op a, struct dz_op b, struct dz_op c)
{
	DZ__V(3); v[0] = a; v[1] = b; v[2] = c; return DZ__M_CALL(3);
}
DZ__AINLINE int dz__m5(DZ__M_HEAD, struct dz_op a, struct dz_op b, struct dz_op c,
                       struct dz_op d)
{
	DZ__V(4); v[0] = a; v[1] = b; v[2] = c; v[3] = d; return DZ__M_CALL(4);
}
DZ__AINLINE int dz__m6(DZ__M_HEAD, struct dz_op a, struct dz_op b, struct dz_op c,
                       struct dz_op d, struct dz_op e)
{
	DZ__V(5); v[0] = a; v[1] = b; v[2] = c; v[3] = d; v[4] = e; return DZ__M_CALL(5);
}

#define dz_enc_at(dst, cap, mode, addr, ...) \
	DZ__X(DZ__CAT(dz__e, DZ__NARG(__VA_ARGS__))(dst, cap, mode, addr, __VA_ARGS__))
#define dz_enc(dst, cap, mode, ...) dz_enc_at(dst, cap, mode, 0, __VA_ARGS__)
#define dz_emit(as, ...) \
	DZ__X(DZ__CAT(dz__m, DZ__NARG(__VA_ARGS__))(as, __VA_ARGS__))

#ifdef __cplusplus
}
#endif

#endif /* DIZAM_H */

/* ========================================================== implementation */
#ifdef DZ_IMPLEMENTATION
#ifndef DIZAM_IMPL_ONCE
#define DIZAM_IMPL_ONCE

/*
 * Nothing but dz_version() is implemented yet.  Tables are spliced between
 * DZ_TABLES_BEGIN and DZ_TABLES_END by tools/dz_gen.py (PLAN.md, section 6).
 */

/* DZ_TABLES_BEGIN */
/*
 * Decode-side tables.  Generated by tools/dz_gen.py (dz_sel.py,
 * dz_tabs.py); do not edit, regenerate.
 *
 * Inputs: Intel XED v2026.11.29, 11243 patterns (Apache-2.0); 2 patterns from
 * tools/overlay/rows.dzo; feature switches from tools/overlay/vendor.dzo.
 * Rows: 2960 (+ 8 error rows = DZ__NROW 2968).  Mnemonic ids: 1985.
 * Bytes: 20699 (length tier 1816).
 *
 * lt[]     Shape byte per opcode.  Below 0x20: [3:0] immediate class,
 *          [4] has ModRM.  Else [7:5] category: 1 legacy prefix ([4:0]
 *          code: ES CS SS DS FS GS 66 67 F0 F2 F3), 2 REX, 3 escape or
 *          multi-byte prefix (DZ__ESC_*), 4 special (DZ__SK_* slow
 *          kind), 7 no form (DZ__NONE_*).  Rows:
 *            0  legacy map 0, 16/32-bit
 *            1  legacy map 0, 64-bit
 *            2  legacy map 1
 *            3  vex map 1, evex map 1
 *            4  evex map 4
 * sm[]     Low byte below 0x20 or from 0x80: one shape byte for the
 *          whole map.  0x20..0x7F: lt row + 0x20 (legacy map 0 adds 1
 *          in 64-bit mode).  High byte: root row, 0xFF none.
 * imm_k[]  Size state = DZ_F_AMD << 4 | (mode + W in 64-bit mode) << 2
 *          | prefix 67 << 1 | operand-size prefix.
 * root     nd = bits(root, DZ__ROOT_BITS, bits(rix, DZ__RIX_BITS,
 *          row * 32 + (op >> 3)) + (op & 7)): [11:0] first row,
 *          [..:12] shape.  bits(t, w, i) = (LD32(t + (i * w >> 3))
 *          >> (i * w & 7)) & ((1 << w) - 1).
 * shp[]    [DZ__RCP_BITS-1:0] recipe r, above it the offset o:
 *          t = sel[o + (((fw & rcp[2r]) * rcp[2r+1]) >> rsh[r])].
 * sel[]    t < 0x78: row = first row + t.  0x78..0x7F: error row t & 7.
 *          t >= 0x80: probe once more with shape DZ__NTOP + (t & 0x7F).
 * row      bits(row, DZ__ROW_WBITS, id): [10:0] mnemonic base id,
 *          [..:11] class.  Rows 0..7 are error rows (id = DZ_ERR_*).
 * cls[]    [0] condition-code fold, [4:1] operand-size policy,
 *          [7:5] EVEX kind, [13:8] disp8 tuple, [14] immediate is
 *          relative, [15] VSIB, [16] mod ignored, [17] rm ignored,
 *          [18] is4, [31:19] validity class v.
 * vp, rv   i = vp[2v + (mod == 3)]; d = (fw ^ rv[2i+1]) & rv[2i].
 *          d == 0: the row stands.  Else the error row is UD_FEATURE
 *          when d has only DZ__FW_FEAT_* bits, UD_MODE when only those
 *          and DZ__FW_MODE bits, UD_FILTER otherwise.
 *
 * Filter word fw (DZ__FW_* are bit numbers):
 *   all      [2:0] rm, [5:3] reg, 6 mod == 3, 7 prefix 67, [9:8] mode,
 *            10 / 11 effective address size is 16 / 64, [17:16] pp, 23 W
 *   legacy   12 prefix 66, 13 / 14 F2 / F3 is the active repeat prefix,
 *            15 REX2, 18 REX.B, 19 REX2.B4, pp = F3 ? 2 : F2 ? 3 : 66;
 *            (mode << 14) & DZ__FW_FLAG_MASK after DZ_F_NO_HINTS has
 *            set DZ_F_NO_CET and cleared DZ_F_MPX in the mode word
 *   vector   12 DZ_F_NO_APX, 13 aaa != 0, 14 L'L == 3 and not (b and
 *            mod == 3); ext & DZ__FW_EXT_MASK: 18 X4, [26:24] aaa,
 *            27 V4, 28 b, [30:29] L'L, 31 z
 *
 * Operand-size policies (cls [4:1]):
 *    0  default
 *    1  CR_WIDTH
 *    2  CR_WIDTH REFINING66
 *    3  DF64
 *    4  DF64 FORCE64
 *    5  DF64 IMMUNE66_LOOP64
 *    6  FORCE64
 *    7  IGNORE66
 *    8  IMMUNE66
 *    9  IMMUNE_REXW
 *   10  REFINING66
 * disp8 tuples (cls [13:8]): tuple/element bits
 *   0 none 1 EIGHTHMEM/8 2 FULL/16 3 FULL/32 4 FULL/64 5 FULLMEM/8
 *   6 FULLMEM/16 7 FULLMEM/32 8 FULLMEM/64 9 FULLMEM/128 10 HALF/8
 *   11 HALF/16 12 HALF/32 13 HALFMEM/4 14 HALFMEM/8 15 HALFMEM/16
 *   16 HALFMEM/32 17 MEM128/16 18 MEM128/32 19 MEM128/64 20 MOVDDUP/64
 *   21 ONE/8 22 ONE/16 23 ONE/32 24 ONE/32+ONE/64 25 ONE/64 26 QUARTER/16
 *   27 QUARTERMEM/8 28 QUARTERMEM/16 29 TUPLE1_4X/32 30 TUPLE2/32
 *   31 TUPLE2/64 32 TUPLE4/32 33 TUPLE4/64 34 TUPLE8/32
 * EVEX kinds (cls [7:5]): 0 none, 1 AVX-512, 2 promoted VEX, 3 APX ND/NF/ZU,
 *   4 APX SCC + DFV, 5 PUSH2 / POP2
 */
#define DZ__NROW           2968        /* rows, the 8 error rows included */
#define DZ__ROW_BIAS       8           /* first real row; rows below are DZ_ERR_* values */
#define DZ__ROW_UD_OPCODE  3           /* error row = DZ_ERR_UD_OPCODE */
#define DZ__ROW_UD_MODE    4           /* error row = DZ_ERR_UD_MODE */
#define DZ__ROW_UD_FILTER  5           /* error row = DZ_ERR_UD_FILTER */
#define DZ__ROW_UD_FEATURE 6           /* error row = DZ_ERR_UD_FEATURE */
#define DZ__NMNEM          1986        /* mnemonic ids, DZ_MN_INVALID included */
#define DZ__LT_ROWS        5           /* 256-byte rows of lt */
#define DZ__LT_MAP1        512         /* offset of the legacy map 1 row in lt */
#define DZ__LT_MODRM       16          /* lt byte below 0x20: has ModRM */
#define DZ__LT_PREFIX      32          /* lt category 1 */
#define DZ__LT_REX         64          /* lt category 2 */
#define DZ__LT_ESC         96          /* lt category 3 */
#define DZ__LT_SPECIAL     128         /* lt category 4 */
#define DZ__LT_NONE        224         /* lt category 7 */
#define DZ__ESC_0F         0           /* lt escape code */
#define DZ__ESC_0F38       1           /* lt escape code */
#define DZ__ESC_0F3A       2           /* lt escape code */
#define DZ__ESC_C4         3           /* lt escape code */
#define DZ__ESC_C5         4           /* lt escape code */
#define DZ__ESC_62         5           /* lt escape code */
#define DZ__ESC_8F         6           /* lt escape code */
#define DZ__ESC_D5         7           /* lt escape code */
#define DZ__LT_ESC_LEGACY  16          /* shape of C4 / C5 / 62 / 8F when not a prefix */
#define DZ__SK_MODRM1      0           /* slow kind */
#define DZ__SK_IBIB        1           /* slow kind */
#define DZ__SK_3DNOW       2           /* slow kind */
#define DZ__SK_UD0         3           /* slow kind */
#define DZ__SK_JMPABS      4           /* slow kind */
#define DZ__NONE_OPCODE    0           /* lt category 7: no such opcode */
#define DZ__NONE_MODE      1           /* lt category 7: other CPU modes only */
#define DZ__SM_ROW         32          /* sm low byte 0x20..0x7F: lt row + 0x20 */
#define DZ__NROOT          20          /* root rows (space, map) */
#define DZ__RIX_BITS       12          /* width of a rix entry */
#define DZ__ROOT_BITS      20          /* width of a root entry */
#define DZ__ROOT_SHAPE     12          /* root entry: shape = entry >> 12 */
#define DZ__NSHP           262         /* shapes */
#define DZ__NTOP           169         /* first-probe shapes; the rest are second-probe */
#define DZ__SHP_BITS       19          /* width of a packed shp entry, 0 = dz_u16 */
#define DZ__RCP_BITS       7           /* shape: recipe = low bits, offset above */
#define DZ__NRCP           72          /* recipes */
#define DZ__NSEL           2085        /* bytes of sel */
#define DZ__SEL_ERR        120         /* sel byte >= this: error row (byte & 7) */
#define DZ__SEL_LINK       128         /* sel byte bit: second probe */
#define DZ__ROW_WBITS      19          /* width of a row word */
#define DZ__ROW_MNEM       2047        /* row word: mnemonic base id */
#define DZ__ROW_CLS        11          /* row word: class = word >> 11 */
#define DZ__NCLS           250         /* classes */
#define DZ__CL_CC          0           /* class word: 1 bit */
#define DZ__CL_OSZ         1           /* class word: 4 bits */
#define DZ__CL_EVEX        5           /* class word: 3 bits */
#define DZ__CL_D8          8           /* class word: 6 bits */
#define DZ__CL_REL         14          /* class word: 1 bit */
#define DZ__CL_VSIB        15          /* class word: 1 bit */
#define DZ__CL_MODIGN      16          /* class word: 1 bit */
#define DZ__CL_RMIGN       17          /* class word: 1 bit */
#define DZ__CL_IS4         18          /* class word: 1 bit */
#define DZ__CL_VAL         19          /* class word: validity class */
#define DZ__NVAL           117         /* validity classes (2 bytes each in vp) */
#define DZ__NREC           89          /* validity records (2 dz_u32 each in rv) */
#define DZ__FW_RM0         0           /* fw bit */
#define DZ__FW_RM1         1           /* fw bit */
#define DZ__FW_RM2         2           /* fw bit */
#define DZ__FW_REG0        3           /* fw bit */
#define DZ__FW_REG1        4           /* fw bit */
#define DZ__FW_REG2        5           /* fw bit */
#define DZ__FW_MOD3        6           /* fw bit */
#define DZ__FW_A67         7           /* fw bit */
#define DZ__FW_MODE0       8           /* fw bit */
#define DZ__FW_MODE1       9           /* fw bit */
#define DZ__FW_EA16        10          /* fw bit */
#define DZ__FW_EA64        11          /* fw bit */
#define DZ__FW_P66         12          /* fw bit */
#define DZ__FW_F2          13          /* fw bit */
#define DZ__FW_F3          14          /* fw bit */
#define DZ__FW_REX2        15          /* fw bit */
#define DZ__FW_PP0         16          /* fw bit */
#define DZ__FW_PP1         17          /* fw bit */
#define DZ__FW_B3          18          /* fw bit */
#define DZ__FW_B4          19          /* fw bit */
#define DZ__FW_AMD         22          /* fw bit */
#define DZ__FW_W           23          /* fw bit */
#define DZ__FW_MPX         26          /* fw bit */
#define DZ__FW_NO_APX      27          /* fw bit */
#define DZ__FW_NO_CET      28          /* fw bit */
#define DZ__FW_NO_HINTS    29          /* fw bit */
#define DZ__FW_NO_ABM      30          /* fw bit */
#define DZ__FW_DOC_ONLY    31          /* fw bit */
#define DZ__FW_V_NO_APX    12          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_L0        29          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_AAANZ     13          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_EVL3      14          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_X4        18          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_AAA0      24          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_AAA1      25          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_AAA2      26          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_V4        27          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_B         28          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_L1        30          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_Z         31          /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_FLAG_SHIFT  14          /* legacy flag bits = mode << this */
#define DZ__FW_FLAG_MASK   0xfe400000u /* ... & this */
#define DZ__FW_EXT_MASK    0xff870000u /* vector fw bits taken from ext */
#define DZ__FW_FEAT_L      0xfc400000u /* validity: feature bits */
#define DZ__FW_FEAT_V      4096        /* validity: feature bits */
#define DZ__FW_MODE        3840        /* validity: mode bits */

struct dz__tabs {
	dz_u32 imm_k[64];
	dz_u32 rcp[144];
	dz_u32 cls[250];
	dz_u32 rv[178];
	dz_u16 pfx_set[22];
	dz_u16 pfx_clr[22];
	dz_u16 sm[64];
	dz_u8  shp[626];
	dz_u8  lt[1280];
	dz_u8  mrm[64];
	dz_u8  rsh[72];
	dz_u8  vp[234];
	dz_u8  sel[2085];
	dz_u8  rix[963];
	dz_u8  root[5563];
	dz_u8  row[7052];
};

#ifndef DZ_TABLE_ATTR
#define DZ_TABLE_ATTR
#endif
#ifdef DZ_TABLE_BASE
#define DZ__TAB (*(const struct dz__tabs *)(DZ_TABLE_BASE))
#else
#define DZ__TAB dz__tab
#endif
#if defined(__GNUC__) || defined(__clang__)
#define DZ__TAB_UNUSED __attribute__((unused))
#else
#define DZ__TAB_UNUSED
#endif

DZ_TABLE_ATTR static const struct dz__tabs dz__tab DZ__TAB_UNUSED = {
	/* imm_k: 32 size states x (lo, hi): nibble c = bytes of immediate class c */
	{
		0x24322210u, 0x02148221u, 0x26344210u, 0x04148241u, 0x44322210u,
		0x02148221u, 0x46344210u, 0x04148241u, 0x46344210u, 0x04148241u,
		0x44322210u, 0x02148221u, 0x26344210u, 0x04148241u, 0x24322210u,
		0x02148221u, 0x86344210u, 0x04148241u, 0x84322210u, 0x02148241u,
		0x46344210u, 0x04148241u, 0x44322210u, 0x02148241u, 0x86384210u,
		0x04148241u, 0x86384210u, 0x04148241u, 0x46384210u, 0x04148241u,
		0x46384210u, 0x04148241u, 0x24322210u, 0x02148221u, 0x26344210u,
		0x04148241u, 0x44322210u, 0x02148221u, 0x46344210u, 0x04148241u,
		0x46344210u, 0x04148241u, 0x44322210u, 0x02148221u, 0x26344210u,
		0x04148241u, 0x24322210u, 0x02148221u, 0x86344210u, 0x04148241u,
		0x84322210u, 0x02148221u, 0x46344210u, 0x04148241u, 0x44322210u,
		0x02148221u, 0x86384210u, 0x04148241u, 0x86384210u, 0x04148241u,
		0x46384210u, 0x04148241u, 0x46384210u, 0x04148241u
	},
	/* rcp: recipes: (mask, mul) pairs */
	{
		0x00000000u, 0x00000000u, 0x08808000u, 0x00004090u, 0x00001100u,
		0x00480000u, 0x00800200u, 0x00200100u, 0x00801300u, 0x00140100u,
		0x00008c00u, 0x00090000u, 0x00000038u, 0x00000001u, 0x000c4000u,
		0x00009000u, 0x00838000u, 0x00002100u, 0x00000078u, 0x00000001u,
		0x00000060u, 0x00000001u, 0x00000019u, 0x28000000u, 0x40004000u,
		0x00010002u, 0x20000040u, 0x01000004u, 0x00030000u, 0x00000001u,
		0x00030040u, 0x00804000u, 0x20000078u, 0x01000004u, 0x04000000u,
		0x00000001u, 0x0000405au, 0x06010000u, 0x00830000u, 0x00002100u,
		0x00020018u, 0x04004000u, 0x00000007u, 0x00000001u, 0x00002007u,
		0x10040000u, 0x00030078u, 0x00804000u, 0x00020070u, 0x01004000u,
		0x10022000u, 0x00012008u, 0x00400000u, 0x00000001u, 0x00004038u,
		0x02020000u, 0x00030240u, 0x00504000u, 0x00830200u, 0x00082100u,
		0x00010008u, 0x08008000u, 0x00010030u, 0x02008000u, 0x20030020u,
		0x00802004u, 0x00000030u, 0x00000001u, 0x0000004fu, 0x10200000u,
		0x00000003u, 0x00000001u, 0x00010028u, 0x06008000u, 0x00000018u,
		0x00000001u, 0x00830040u, 0x00402100u, 0x50800000u, 0x00000049u,
		0x00000043u, 0x22000000u, 0x00800001u, 0x40000100u, 0x00010007u,
		0x10008000u, 0x18030000u, 0x00001008u, 0x18020000u, 0x00001008u,
		0x18000008u, 0x04000008u, 0x00020030u, 0x02004000u, 0x00809000u,
		0x00028100u, 0x0000003fu, 0x00000001u, 0x00000066u, 0x0a000000u,
		0x00030007u, 0x08004000u, 0x00030440u, 0x00484000u, 0x10800020u,
		0x01000088u, 0x20800025u, 0x0c000042u, 0x10000025u, 0x11000008u,
		0x00020038u, 0x02004000u, 0x00800000u, 0x00000001u, 0x00810008u,
		0x04004100u, 0x00030008u, 0x04004000u, 0x00830030u, 0x00802100u,
		0x00830004u, 0x04002100u, 0x00830020u, 0x00802100u, 0x00800038u,
		0x02000100u, 0x00820028u, 0x03002100u, 0x60800000u, 0x00000042u,
		0x00030006u, 0x08004000u, 0x00820038u, 0x01002100u, 0x08000040u,
		0x01000010u, 0x08010000u, 0x00004010u, 0x18000038u, 0x01000008u,
		0x18020008u, 0x02001008u, 0x10810008u, 0x02002088u
	},
	/* cls: class words */
	{
		0x00000000u, 0x00080000u, 0x00000006u, 0x00100000u, 0x00180000u,
		0x00200000u, 0x0028400du, 0x00300000u, 0x00380000u, 0x00400000u,
		0x00200006u, 0x00280000u, 0x00480000u, 0x00500000u, 0x00580000u,
		0x0000000au, 0x00600000u, 0x00604000u, 0x00680000u, 0x00700000u,
		0x0028400au, 0x0078400cu, 0x00804000u, 0x0088400cu, 0x00280012u,
		0x00284008u, 0x0028400cu, 0x0038000cu, 0x00900000u, 0x00980000u,
		0x00600014u, 0x00900014u, 0x00900006u, 0x0008000eu, 0x0020000cu,
		0x00a00000u, 0x00a80000u, 0x00000014u, 0x0000000eu, 0x00380014u,
		0x00b00000u, 0x00b80000u, 0x00c00000u, 0x00c80014u, 0x00d00000u,
		0x00d80000u, 0x00e00000u, 0x00e80000u, 0x00f00000u, 0x00010002u,
		0x00000001u, 0x00200014u, 0x00000002u, 0x00f80000u, 0x01000000u,
		0x00620000u, 0x01080000u, 0x01100000u, 0x01180000u, 0x00380010u,
		0x0038000eu, 0x00600006u, 0x01080010u, 0x0060000eu, 0x01200000u,
		0x01280000u, 0x00380004u, 0x00000010u, 0x00200010u, 0x01300000u,
		0x01380000u, 0x01400000u, 0x01480000u, 0x01500000u, 0x01580000u,
		0x01608000u, 0x00040000u, 0x01680720u, 0x01701720u, 0x01780020u,
		0x01680820u, 0x01701920u, 0x01800720u, 0x01881720u, 0x01800820u,
		0x01881920u, 0x01901e20u, 0x01980020u, 0x01901920u, 0x01681420u,
		0x01a01e20u, 0x01a01920u, 0x01a80320u, 0x01a80420u, 0x01b01820u,
		0x01b80720u, 0x01b80820u, 0x01c01720u, 0x01c01920u, 0x01c80320u,
		0x01d01720u, 0x01c80420u, 0x01d01920u, 0x01d80320u, 0x01d80420u,
		0x01c80c20u, 0x01e00520u, 0x01e00620u, 0x01e80520u, 0x01e80620u,
		0x01f00320u, 0x01f81720u, 0x02001920u, 0x01680520u, 0x01680620u,
		0x02080320u, 0x02100520u, 0x01f81920u, 0x01800520u, 0x01800620u,
		0x02180040u, 0x02200040u, 0x02280040u, 0x02300320u, 0x02381720u,
		0x02300420u, 0x02381920u, 0x02401620u, 0x02480020u, 0x01e01120u,
		0x01e01220u, 0x01e01320u, 0x01800e20u, 0x01801b20u, 0x01800120u,
		0x02500f20u, 0x01800f20u, 0x01801c20u, 0x01801020u, 0x01681720u,
		0x01681e20u, 0x01681920u, 0x02582020u, 0x02581f20u, 0x02602220u,
		0x02602120u, 0x02080420u, 0x01680e20u, 0x01681b20u, 0x01680120u,
		0x01680f20u, 0x01681c20u, 0x01681020u, 0x01f00420u, 0x02680020u,
		0x02700020u, 0x02200020u, 0x02780020u, 0x02800020u, 0x02881720u,
		0x02881920u, 0x02901d20u, 0x01681520u, 0x01681620u, 0x01801520u,
		0x01801620u, 0x02980320u, 0x02980420u, 0x01a80220u, 0x02080220u,
		0x02a00020u, 0x02a80020u, 0x01801720u, 0x01801920u, 0x02b09720u,
		0x02b09920u, 0x02b81d20u, 0x02c09720u, 0x02c09920u, 0x02c80320u,
		0x02c80420u, 0x02100720u, 0x02100920u, 0x02d00040u, 0x02d80040u,
		0x02e00040u, 0x02e80020u, 0x01c80220u, 0x01d01620u, 0x01e00820u,
		0x01f81520u, 0x01f81620u, 0x01e02020u, 0x01e01f20u, 0x01802020u,
		0x01801f20u, 0x02f02220u, 0x02f02120u, 0x02f82220u, 0x02f82120u,
		0x03000f20u, 0x02401520u, 0x02401720u, 0x03081920u, 0x02100820u,
		0x01d80220u, 0x03100220u, 0x03100320u, 0x03100420u, 0x03181620u,
		0x03181720u, 0x03181920u, 0x02300220u, 0x02381620u, 0x01f00220u,
		0x02100420u, 0x03200060u, 0x03280060u, 0x03300081u, 0x03200061u,
		0x03380061u, 0x03400061u, 0x03480061u, 0x03500061u, 0x02180060u,
		0x02200060u, 0x03580060u, 0x03600060u, 0x036800acu, 0x02280060u,
		0x01701620u, 0x01881620u, 0x01680a20u, 0x01c01620u, 0x03701620u,
		0x01680d20u, 0x03781020u, 0x01c81a20u, 0x01c80b20u, 0x03800720u,
		0x03800520u, 0x03800820u, 0x03800620u, 0x03880220u, 0x02980220u,
		0x02881620u, 0x03900820u, 0x03980820u, 0x03a00040u, 0x01440000u
	},
	/* rv: validity records: (mask, value) pairs */
	{
		0x00000000u, 0x00000000u, 0x00000200u, 0x00000000u, 0x08008000u,
		0x00008000u, 0x00000040u, 0x00000000u, 0x00000200u, 0x00000200u,
		0x00008000u, 0x00000000u, 0x80000200u, 0x00000000u, 0x000c0000u,
		0x00000000u, 0x08008080u, 0x00008000u, 0x00008200u, 0x00000200u,
		0x80000000u, 0x00000000u, 0x00000040u, 0x00000040u, 0x00008c00u,
		0x00000000u, 0x00000400u, 0x00000400u, 0x00008280u, 0x00000200u,
		0x00000400u, 0x00000000u, 0x20000000u, 0x00000000u, 0x20000000u,
		0x20000000u, 0x04000000u, 0x00000000u, 0x04000400u, 0x04000000u,
		0x04000000u, 0x04000000u, 0x10000000u, 0x00000000u, 0x10000200u,
		0x00000200u, 0x20000200u, 0x00000200u, 0x10000000u, 0x10000000u,
		0x00000800u, 0x00000000u, 0x40000000u, 0x00000000u, 0x00400000u,
		0x00000000u, 0x00400000u, 0x00400000u, 0x18044000u, 0x00000000u,
		0x18040000u, 0x00000000u, 0x10040000u, 0x00000000u, 0x98044000u,
		0x00000000u, 0x98040000u, 0x00000000u, 0xf0042000u, 0x00000000u,
		0xf8042000u, 0x00000000u, 0x00044000u, 0x00000000u, 0x10044000u,
		0x00000000u, 0x90042000u, 0x00000000u, 0x80042000u, 0x00000000u,
		0x98046000u, 0x00000000u, 0x98042000u, 0x00000000u, 0x88042000u,
		0x00000000u, 0x08044000u, 0x00000000u, 0x00040000u, 0x00000000u,
		0x90044000u, 0x00000000u, 0x80044000u, 0x00000000u, 0xf8042200u,
		0x00000200u, 0x90046000u, 0x00000000u, 0xf8003200u, 0x00000200u,
		0xf8043200u, 0x00000200u, 0x90040000u, 0x00000000u, 0x80040000u,
		0x00000000u, 0x78040000u, 0x40000000u, 0x80046200u, 0x00000200u,
		0x78003200u, 0x00000200u, 0xf0042200u, 0x40000200u, 0x70040000u,
		0x40000000u, 0x80046000u, 0x00000000u, 0x18044200u, 0x00000200u,
		0x90046400u, 0x00002000u, 0xf0042400u, 0x40002000u, 0x68040000u,
		0x40000000u, 0xf0003200u, 0x00000200u, 0xf3001200u, 0x00000200u,
		0xf3041200u, 0x00000200u, 0xf0043200u, 0x00000200u, 0xf8042200u,
		0x40000200u, 0xf8040000u, 0x40000000u, 0xf0042200u, 0x00000200u,
		0x88044000u, 0x00000000u, 0xe3001200u, 0x00000200u, 0xe3041200u,
		0x00000200u, 0xe0003200u, 0x00000200u, 0xe0043200u, 0x00000200u,
		0xf0001200u, 0x00000200u, 0xf0041200u, 0x00000200u, 0xfb003200u,
		0x00002200u, 0xfb043200u, 0x00002200u, 0xe8003200u, 0x00000200u,
		0xe8043200u, 0x00000200u, 0xf0003200u, 0x10000200u, 0xf0043200u,
		0x10000200u, 0xeb001200u, 0x00000200u, 0xeb041200u, 0x00000200u,
		0xfb001200u, 0x00000200u, 0xfb041200u, 0x00000200u, 0x88046000u,
		0x00000000u, 0x78043200u, 0x00000200u
	},
	/* pfx_set: prefix scan: bits set, index = prefix code + 11 * (64-bit mode) */
	{
		32, 8256, 96, 16512, 160, 192, 1, 2, 4, 16, 8, 0, 8192, 0, 16384,
		160, 192, 1, 2, 4, 16, 8
	},
	/* pfx_clr: prefix scan: bits cleared */
	{
		224, 224, 224, 224, 224, 224, 0, 0, 0, 8, 16, 0, 0, 0, 0, 224, 224,
		0, 0, 0, 8, 16
	},
	/* sm: per space << 4 | map: [7:0] shape code, [15:8] root row */
	{
		0x0020, 0x0122, 0x0210, 0x0311, 0xffe0, 0xffe0, 0xffe0, 0xffe0,
		0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0x0482,
		0xffe0, 0x0523, 0x0610, 0x0711, 0xffe0, 0x0810, 0xffe0, 0x091c,
		0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0,
		0xffe0, 0x0a23, 0x0b10, 0x0c11, 0x0d24, 0x0e10, 0x0f10, 0x101c,
		0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0,
		0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0,
		0x1111, 0x1210, 0x131c, 0xffe0, 0xffe0, 0xffe0, 0xffe0, 0xffe0
	},
	/* shp: shapes */
	{
		0, 0, 8, 196, 149, 32, 72, 6, 103, 66, 8, 146, 66, 94, 25, 2, 193,
		16, 59, 7, 36, 33, 68, 9, 33, 76, 16, 113, 50, 72, 59, 67, 96, 37, 2,
		69, 209, 118, 139, 196, 74, 68, 74, 34, 84, 18, 177, 178, 136, 172,
		69, 102, 21, 176, 196, 144, 34, 134, 8, 49, 132, 86, 34, 88, 6, 81,
		194, 56, 147, 70, 220, 57, 2, 225, 145, 90, 14, 241, 120, 196, 22,
		36, 16, 34, 21, 24, 185, 192, 68, 180, 72, 66, 193, 17, 26, 142, 237,
		113, 132, 137, 3, 118, 38, 226, 65, 201, 45, 74, 112, 57, 234, 206,
		17, 100, 14, 233, 153, 164, 73, 37, 185, 44, 225, 114, 9, 0, 6, 157,
		24, 250, 131, 65, 36, 152, 120, 113, 0, 72, 134, 78, 52, 129, 224,
		24, 153, 77, 192, 60, 162, 203, 17, 30, 142, 188, 155, 140, 210, 36,
		187, 56, 17, 83, 9, 175, 71, 122, 57, 192, 99, 18, 95, 157, 144, 241,
		244, 221, 39, 191, 64, 49, 211, 9, 154, 78, 212, 132, 2, 207, 241,
		29, 19, 216, 17, 5, 195, 168, 240, 70, 137, 55, 73, 152, 73, 202, 76,
		82, 100, 242, 58, 163, 198, 155, 144, 207, 132, 118, 38, 174, 51, 73,
		35, 82, 128, 57, 166, 167, 20, 121, 165, 202, 51, 133, 141, 41, 110,
		38, 9, 102, 10, 156, 73, 132, 77, 50, 108, 18, 98, 147, 20, 115, 100,
		222, 39, 198, 38, 57, 54, 193, 174, 78, 228, 76, 130, 108, 146, 100,
		147, 40, 155, 100, 153, 163, 243, 38, 97, 54, 9, 143, 73, 154, 77,
		16, 108, 18, 103, 167, 60, 43, 133, 30, 42, 208, 82, 165, 55, 161,
		166, 73, 40, 77, 18, 109, 18, 105, 147, 89, 82, 133, 142, 35, 245,
		28, 173, 55, 201, 180, 73, 168, 77, 82, 109, 18, 107, 147, 216, 153,
		228, 218, 42, 118, 88, 193, 150, 73, 182, 86, 180, 57, 98, 207, 81,
		123, 165, 220, 91, 5, 15, 43, 219, 28, 189, 231, 120, 29, 71, 240,
		57, 138, 207, 20, 61, 159, 112, 115, 165, 155, 41, 124, 38, 251, 49,
		169, 166, 9, 41, 77, 68, 105, 50, 59, 19, 240, 152, 196, 219, 36,
		223, 38, 1, 231, 72, 190, 82, 243, 57, 162, 207, 81, 125, 161, 236,
		19, 4, 201, 43, 225, 42, 193, 97, 136, 56, 88, 16, 40, 186, 79, 17,
		126, 177, 248, 81, 148, 159, 34, 253, 42, 228, 160, 104, 63, 69, 252,
		41, 234, 79, 145, 127, 177, 0, 138, 69, 144, 163, 255, 28, 1, 40, 11,
		7, 89, 64, 200, 66, 162, 98, 7, 178, 160, 144, 133, 133, 33, 16, 20,
		80, 50, 11, 161, 89, 12, 129, 130, 40, 52, 63, 180, 140, 11, 13, 80,
		45, 48, 108, 81, 244, 9, 49, 82, 200, 25, 130, 99, 19, 70, 183, 56,
		194, 101, 32, 110, 3, 113, 29, 136, 251, 64, 92, 8, 10, 10, 16, 55,
		130, 185, 148, 203, 197, 92, 46, 231, 60, 9, 88, 106, 64, 79, 4, 122,
		194, 96, 19, 72, 46, 52, 186, 69, 146, 46, 69, 118, 161, 177, 11,
		142, 9, 226, 240, 66, 137, 23, 75, 188, 96, 162, 160, 81, 47, 154,
		122, 225, 228, 139, 167, 95, 64, 1, 131, 110, 34, 51, 189, 136, 226,
		133, 212, 36, 233, 130, 49, 229, 208, 27, 97, 120, 156, 162, 14, 152,
		117, 195, 145, 25, 150, 13, 81, 111, 38, 217, 229, 32, 155, 98, 128,
		244, 136, 169, 24, 34, 198, 160, 106, 133, 221, 49, 170, 122, 97,
		101, 0, 16, 3, 130, 1, 0, 0, 0
	},
	/* lt: length shapes, 256 per row */
	{
		0x10, 0x10, 0x10, 0x10, 0x01, 0x03, 0x00, 0x00, 0x10, 0x10, 0x10,
		0x10, 0x01, 0x03, 0x00, 0x60, 0x10, 0x10, 0x10, 0x10, 0x01, 0x03,
		0x00, 0x00, 0x10, 0x10, 0x10, 0x10, 0x01, 0x03, 0x00, 0x00, 0x10,
		0x10, 0x10, 0x10, 0x01, 0x03, 0x20, 0x00, 0x10, 0x10, 0x10, 0x10,
		0x01, 0x03, 0x21, 0x00, 0x10, 0x10, 0x10, 0x10, 0x01, 0x03, 0x22,
		0x00, 0x10, 0x10, 0x10, 0x10, 0x01, 0x03, 0x23, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x65,
		0x10, 0x24, 0x25, 0x26, 0x27, 0x03, 0x13, 0x01, 0x11, 0x00, 0x00,
		0x00, 0x00, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x11, 0x13, 0x11, 0x11,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x07, 0x07, 0x07, 0x00,
		0x00, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x04, 0x04, 0x04,
		0x04, 0x04, 0x04, 0x04, 0x04, 0x11, 0x11, 0x02, 0x00, 0x63, 0x64,
		0x11, 0x13, 0x05, 0x00, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x10,
		0x10, 0x10, 0x10, 0x01, 0x01, 0x00, 0x00, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x08, 0x08, 0x08, 0x08, 0x01, 0x01, 0x01,
		0x01, 0x09, 0x09, 0x06, 0x08, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00,
		0x29, 0x2a, 0x00, 0x00, 0x1d, 0x1e, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x01, 0x03, 0xe1, 0xe1,
		0x10, 0x10, 0x10, 0x10, 0x01, 0x03, 0xe1, 0x60, 0x10, 0x10, 0x10,
		0x10, 0x01, 0x03, 0xe1, 0xe1, 0x10, 0x10, 0x10, 0x10, 0x01, 0x03,
		0xe1, 0xe1, 0x10, 0x10, 0x10, 0x10, 0x01, 0x03, 0x20, 0xe1, 0x10,
		0x10, 0x10, 0x10, 0x01, 0x03, 0x21, 0xe1, 0x10, 0x10, 0x10, 0x10,
		0x01, 0x03, 0x22, 0xe1, 0x10, 0x10, 0x10, 0x10, 0x01, 0x03, 0x23,
		0xe1, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
		0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xe1, 0xe1, 0x65, 0x10, 0x24, 0x25, 0x26, 0x27, 0x03, 0x13, 0x01,
		0x11, 0x00, 0x00, 0x00, 0x00, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x11,
		0x13, 0xe1, 0x11, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0xe1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x84,
		0x07, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
		0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x11, 0x11, 0x02,
		0x00, 0x63, 0x64, 0x11, 0x13, 0x05, 0x00, 0x02, 0x00, 0x00, 0x01,
		0xe1, 0x00, 0x10, 0x10, 0x10, 0x10, 0xe1, 0x67, 0x00, 0x00, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x08, 0x08, 0x08, 0x08,
		0x01, 0x01, 0x01, 0x01, 0x09, 0x09, 0xe1, 0x08, 0x00, 0x00, 0x00,
		0x00, 0x28, 0x00, 0x29, 0x2a, 0x00, 0x00, 0x1d, 0x1e, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0xe0,
		0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0xe0, 0x10, 0x00, 0x82,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x80, 0x80, 0x80, 0x80, 0xe0, 0xe0,
		0xe0, 0xe0, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x61, 0xe0, 0x62, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x11, 0x11, 0x11,
		0x11, 0x10, 0x10, 0x10, 0x00, 0x81, 0x10, 0xe0, 0xe0, 0x10, 0x10,
		0x10, 0x10, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
		0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x00, 0x00, 0x00, 0x10, 0x11, 0x10, 0x10, 0x10, 0x00, 0x00,
		0x00, 0x10, 0x11, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x11, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x11, 0x10, 0x11, 0x11, 0x11, 0x10, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x83, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0x10, 0xe0,
		0x10, 0x10, 0x10, 0x10, 0xe0, 0xe0, 0x10, 0x10, 0xe0, 0xe0, 0xe0,
		0xe0, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x11, 0x11, 0x11, 0x11, 0x10, 0x10, 0x10, 0x00, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x10,
		0x10, 0x10, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0x10, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x11, 0xe0, 0x11, 0x11, 0x11, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0xe0, 0x10, 0x10, 0x10, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0x10,
		0x10, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0x10, 0x10, 0x10, 0xe0,
		0xe0, 0xe0, 0xe0, 0x10, 0x10, 0x10, 0x10, 0xe0, 0xe0, 0xe0, 0xe0,
		0x10, 0x10, 0x10, 0x10, 0x11, 0xe0, 0xe0, 0xe0, 0x10, 0x10, 0x10,
		0x10, 0x11, 0xe0, 0xe0, 0xe0, 0x10, 0x10, 0x10, 0x10, 0xe0, 0xe0,
		0xe0, 0xe0, 0x10, 0x10, 0x10, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0x10,
		0xe0, 0xe0, 0xe0, 0x10, 0x10, 0xe0, 0xe0, 0x13, 0xe0, 0x11, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x11, 0x13, 0xe0,
		0x11, 0x10, 0x10, 0xe0, 0xe0, 0x10, 0xe0, 0x10, 0x10, 0xe0, 0xe0,
		0xe0, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x10, 0xe0,
		0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x11, 0x11, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0x10, 0x10, 0x10, 0x10, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0,
		0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0x10,
		0x10, 0x10, 0xe0, 0x10, 0x10, 0x1d, 0x1e, 0x10, 0x10, 0xe0, 0xe0,
		0x10, 0xe0, 0x10, 0x10
	},
	/* mrm: ModRM: index a16 << 5 | mod << 3 | rm */
	{
		0x01, 0x01, 0x01, 0x01, 0x32, 0x45, 0x01, 0x01, 0x02, 0x02, 0x02,
		0x02, 0x13, 0x02, 0x02, 0x02, 0x05, 0x05, 0x05, 0x05, 0x16, 0x05,
		0x05, 0x05, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01,
		0x01, 0x01, 0x01, 0x01, 0x01, 0x43, 0x01, 0x02, 0x02, 0x02, 0x02,
		0x02, 0x02, 0x02, 0x02, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
		0x03, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81
	},
	/* rsh: recipes: shift */
	{
		0, 29, 30, 30, 28, 29, 3, 29, 28, 3, 5, 29, 30, 30, 16, 29, 27, 26,
		27, 29, 29, 0, 28, 26, 28, 29, 22, 28, 28, 28, 30, 29, 28, 4, 27, 0,
		29, 3, 28, 29, 29, 30, 28, 28, 29, 29, 29, 29, 0, 28, 27, 28, 29, 27,
		28, 28, 23, 29, 29, 27, 28, 28, 28, 28, 29, 28, 27, 30, 30, 27, 28,
		28
	},
	/* vp: validity classes: record for mod != 3, record for mod == 3 */
	{
		0, 0, 1, 1, 2, 2, 1, 3, 4, 4, 5, 5, 6, 6, 0, 3, 7, 7, 8, 8, 9, 9, 10,
		10, 11, 0, 0, 10, 11, 10, 12, 12, 13, 13, 14, 14, 11, 4, 11, 15, 16,
		3, 17, 3, 17, 0, 18, 3, 19, 3, 19, 20, 19, 19, 11, 21, 11, 22, 11,
		23, 11, 24, 11, 25, 5, 3, 4, 3, 9, 3, 26, 26, 27, 27, 28, 28, 11, 16,
		11, 17, 16, 16, 23, 23, 17, 17, 23, 3, 15, 3, 29, 29, 30, 3, 11, 31,
		32, 29, 33, 3, 34, 3, 11, 34, 35, 3, 36, 37, 38, 39, 40, 3, 41, 42,
		43, 43, 31, 44, 36, 36, 37, 37, 45, 45, 46, 45, 35, 35, 47, 47, 43,
		29, 48, 48, 49, 50, 49, 3, 11, 50, 46, 46, 51, 52, 34, 34, 11, 35,
		29, 43, 29, 3, 53, 3, 11, 40, 11, 54, 55, 3, 11, 56, 31, 31, 57, 3,
		58, 48, 11, 29, 11, 59, 60, 3, 31, 3, 61, 3, 62, 43, 63, 3, 64, 65,
		63, 66, 11, 67, 57, 57, 68, 53, 32, 43, 69, 69, 70, 32, 33, 33, 71,
		72, 73, 74, 75, 76, 77, 3, 11, 78, 79, 80, 81, 82, 83, 84, 85, 86,
		11, 82, 41, 41, 40, 40, 59, 3, 87, 40, 67, 67, 56, 56, 11, 88
	},
	/* sel: selector bytes */
	{
		0, 168, 169, 2, 3, 170, 171, 172, 7, 125, 125, 125, 125, 125, 8, 9,
		10, 125, 125, 125, 125, 125, 125, 11, 12, 125, 125, 125, 125, 125,
		125, 13, 125, 125, 125, 125, 125, 173, 125, 15, 125, 16, 17, 18, 19,
		173, 174, 21, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		125, 125, 125, 125, 22, 125, 0, 0, 0, 0, 0, 0, 0, 0, 7, 7, 7, 7, 7,
		7, 7, 7, 8, 125, 125, 125, 125, 125, 125, 125, 9, 9, 9, 9, 9, 9, 9,
		9, 10, 11, 125, 125, 12, 13, 125, 125, 14, 15, 16, 17, 18, 19, 20,
		125, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36,
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 5, 13, 14, 15, 15, 15, 15,
		12, 5, 13, 14, 8, 9, 10, 11, 12, 5, 13, 14, 0, 0, 0, 0, 160, 160, 0,
		0, 0, 0, 161, 162, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 158, 158, 0,
		0, 0, 0, 159, 159, 186, 187, 186, 125, 186, 125, 186, 125, 186, 125,
		186, 125, 186, 125, 186, 125, 125, 188, 125, 125, 125, 125, 125, 125,
		125, 125, 125, 125, 125, 125, 125, 125, 7, 8, 9, 10, 11, 12, 13, 14,
		125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		50, 125, 125, 125, 125, 125, 125, 125, 61, 125, 15, 16, 17, 18, 125,
		125, 125, 19, 125, 125, 125, 125, 45, 46, 47, 48, 125, 125, 51, 125,
		125, 125, 125, 125, 125, 125, 62, 125, 125, 125, 125, 125, 20, 21,
		125, 125, 22, 23, 24, 25, 125, 125, 125, 125, 125, 125, 125, 125,
		125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		125, 125, 34, 125, 125, 125, 125, 125, 35, 36, 125, 125, 125, 125,
		125, 125, 125, 125, 52, 125, 53, 125, 54, 55, 56, 57, 63, 64, 125,
		125, 125, 125, 125, 125, 37, 38, 39, 40, 41, 42, 43, 44, 37, 38, 125,
		125, 41, 42, 125, 125, 37, 38, 58, 125, 41, 42, 59, 60, 37, 38, 125,
		125, 41, 42, 65, 66, 4, 4, 12, 13, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
		4, 8, 9, 4, 4, 17, 9, 12, 13, 8, 9, 12, 13, 8, 9, 12, 13, 0, 125,
		125, 125, 2, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		125, 125, 1, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		3, 3, 3, 3, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		125, 4, 125, 125, 125, 125, 0, 1, 125, 125, 2, 3, 125, 125, 125, 125,
		125, 125, 125, 125, 125, 125, 4, 5, 125, 125, 6, 7, 125, 125, 125,
		125, 125, 125, 125, 125, 125, 0, 1, 2, 3, 4, 5, 6, 7, 125, 125, 125,
		125, 125, 125, 125, 7, 0, 1, 2, 3, 4, 5, 6, 125, 0, 1, 2, 3, 4, 5, 6,
		125, 0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 125, 125, 125, 125, 125, 125, 125,
		125, 2, 3, 125, 125, 125, 125, 125, 125, 2, 3, 125, 125, 125, 125, 0,
		1, 1, 0, 1, 0, 0, 0, 1, 2, 1, 2, 1, 2, 1, 0, 0, 1, 1, 2, 1, 0, 0, 0,
		1, 2, 2, 124, 125, 124, 2, 125, 0, 1, 2, 125, 1, 0, 0, 1, 0, 1, 2,
		125, 3, 4, 2, 125, 0, 1, 0, 125, 0, 125, 0, 125, 0, 125, 0, 125, 0,
		125, 0, 125, 0, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2,
		3, 125, 4, 125, 5, 6, 7, 8, 9, 138, 15, 16, 125, 0, 1, 2, 3, 4, 5, 6,
		7, 8, 9, 2, 3, 10, 11, 12, 13, 0, 1, 2, 3, 4, 125, 5, 6, 7, 8, 2, 3,
		9, 10, 125, 125, 0, 1, 2, 3, 4, 146, 5, 6, 147, 148, 149, 150, 4,
		151, 5, 152, 157, 1, 1, 1, 157, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 167,
		125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		125, 175, 176, 177, 178, 125, 125, 125, 179, 175, 125, 125, 180, 125,
		125, 125, 181, 125, 125, 125, 125, 125, 125, 125, 125, 0, 1, 2, 3,
		125, 125, 125, 125, 125, 125, 2, 3, 0, 125, 4, 5, 2, 124, 125, 125,
		4, 124, 1, 125, 125, 125, 0, 0, 125, 125, 125, 125, 125, 125, 0, 1,
		125, 125, 125, 125, 0, 0, 125, 125, 125, 125, 125, 125, 1, 1, 125,
		125, 125, 125, 125, 125, 125, 125, 0, 0, 1, 1, 125, 125, 125, 125, 0,
		2, 1, 1, 125, 125, 0, 0, 1, 1, 125, 125, 2, 2, 125, 125, 125, 125,
		125, 125, 2, 3, 0, 0, 125, 125, 1, 2, 125, 125, 125, 125, 3, 3, 125,
		125, 4, 5, 0, 1, 125, 125, 2, 2, 125, 125, 125, 125, 3, 125, 125,
		125, 4, 4, 0, 1, 125, 125, 2, 2, 125, 125, 125, 125, 3, 125, 125,
		125, 125, 125, 125, 125, 0, 0, 1, 1, 125, 125, 125, 125, 0, 2, 3, 3,
		125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		204, 125, 125, 125, 0, 125, 125, 125, 125, 125, 125, 125, 0, 125,
		125, 125, 0, 125, 125, 125, 153, 125, 125, 125, 125, 125, 125, 125,
		153, 125, 125, 125, 153, 125, 125, 125, 125, 125, 0, 125, 1, 2, 3, 4,
		125, 125, 0, 125, 1, 125, 3, 125, 125, 125, 125, 125, 0, 1, 125, 125,
		125, 125, 125, 125, 125, 125, 125, 125, 1, 1, 1, 1, 5, 5, 5, 5, 9, 9,
		9, 9, 12, 125, 125, 125, 3, 3, 3, 3, 7, 7, 7, 7, 11, 125, 125, 125,
		15, 15, 15, 15, 0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 125, 125,
		125, 2, 1, 126, 1, 3, 3, 126, 3, 4, 4, 126, 126, 5, 5, 126, 126, 2,
		1, 126, 1, 3, 3, 126, 3, 4, 1, 126, 1, 5, 5, 126, 126, 0, 1, 3, 1, 3,
		1, 3, 1, 3, 1, 3, 1, 3, 1, 3, 1, 4, 4, 10, 11, 4, 4, 14, 15, 4, 4,
		19, 20, 4, 4, 14, 15, 125, 125, 125, 125, 125, 125, 125, 125, 0, 1,
		2, 125, 125, 125, 125, 125, 0, 125, 125, 125, 125, 125, 125, 125, 0,
		1, 2, 3, 4, 5, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 0,
		125, 125, 125, 125, 125, 125, 125, 0, 1, 0, 1, 2, 3, 2, 3, 125, 125,
		125, 125, 125, 125, 125, 125, 125, 125, 125, 0, 125, 125, 125, 1,
		125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 0, 125, 1,
		125, 2, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 0,
		125, 125, 125, 125, 125, 125, 125, 1, 125, 125, 125, 125, 125, 125,
		125, 125, 0, 125, 1, 125, 125, 125, 125, 125, 0, 125, 1, 125, 125,
		125, 125, 125, 0, 125, 1, 125, 125, 125, 125, 125, 125, 125, 125,
		125, 0, 1, 2, 125, 3, 125, 4, 125, 5, 6, 125, 125, 7, 125, 125, 125,
		125, 0, 125, 125, 125, 125, 125, 1, 2, 0, 125, 125, 125, 125, 3, 1,
		0, 125, 1, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125,
		125, 125, 125, 125, 125, 0, 125, 125, 125, 3, 125, 125, 125, 125,
		125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 0, 125, 125, 125,
		1, 125, 125, 125, 2, 125, 0, 1, 125, 125, 125, 125, 125, 125, 0, 1,
		125, 125, 0, 1, 125, 125, 125, 125, 125, 125, 125, 125, 125, 125, 2,
		125, 125, 125, 3, 125, 125, 125, 125, 125, 125, 125, 0, 125, 1, 125,
		2, 125, 125, 125, 3, 125, 4, 125, 0, 0, 0, 1, 0, 126, 0, 126, 0, 0,
		0, 0, 124, 124, 124, 124, 0, 125, 125, 125, 125, 125, 125, 130, 133,
		133, 134, 135, 136, 136, 137, 137, 139, 139, 140, 140, 141, 141, 142,
		143, 144, 133, 140, 140, 141, 141, 137, 137, 0, 1, 2, 3, 4, 5, 145,
		125, 0, 1, 2, 125, 3, 3, 4, 4, 0, 1, 2, 125, 3, 3, 125, 125, 163,
		125, 163, 125, 125, 125, 125, 125, 125, 125, 164, 164, 125, 125, 125,
		125, 166, 125, 125, 125, 125, 125, 125, 125, 125, 125, 0, 0, 1, 2,
		125, 125, 0, 1, 2, 125, 3, 1, 2, 125, 182, 125, 125, 125, 125, 125,
		125, 125, 0, 0, 1, 1, 2, 3, 4, 5, 0, 1, 125, 125, 2, 125, 125, 125,
		125, 125, 125, 125, 125, 184, 125, 184, 192, 192, 125, 125, 125, 125,
		125, 125, 0, 125, 125, 125, 125, 1, 125, 125, 0, 125, 1, 125, 125, 2,
		125, 3, 0, 1, 2, 125, 3, 125, 125, 125, 125, 0, 1, 2, 125, 3, 4, 5,
		125, 0, 1, 2, 125, 125, 1, 2, 125, 125, 125, 125, 125, 196, 125, 196,
		0, 1, 2, 3, 4, 5, 2, 3, 0, 1, 125, 2, 125, 125, 125, 3, 125, 125, 0,
		125, 125, 1, 2, 3, 125, 125, 0, 125, 125, 1, 125, 125, 125, 0, 1,
		125, 125, 2, 125, 125, 125, 0, 1, 125, 125, 0, 125, 125, 125, 125, 0,
		125, 125, 1, 2, 125, 125, 0, 1, 125, 125, 0, 2, 125, 125, 125, 198,
		198, 198, 198, 198, 198, 200, 125, 125, 125, 201, 201, 201, 201, 125,
		125, 0, 1, 125, 2, 125, 125, 0, 125, 1, 2, 3, 125, 4, 5, 0, 1, 2, 3,
		125, 4, 125, 125, 0, 1, 125, 2, 125, 125, 125, 125, 0, 1, 125, 2,
		125, 3, 125, 125, 0, 1, 125, 125, 125, 2, 125, 125, 0, 125, 1, 2,
		125, 125, 125, 125, 0, 125, 125, 125, 0, 125, 0, 125, 207, 208, 209,
		125, 4, 0, 209, 125, 210, 210, 125, 125, 211, 211, 211, 211, 153,
		125, 125, 125, 153, 125, 153, 125, 215, 125, 125, 125, 125, 125, 125,
		125, 216, 125, 125, 217, 125, 125, 125, 125, 0, 1, 2, 125, 125, 125,
		2, 125, 125, 0, 125, 1, 125, 125, 125, 2, 125, 0, 1, 125, 125, 125,
		1, 125, 1, 0, 124, 124, 2, 2, 124, 124, 0, 125, 1, 2, 3, 4, 5, 6, 2,
		6, 16, 6, 18, 6, 18, 6, 0, 125, 4, 5, 2, 3, 1, 125, 125, 0, 125, 0,
		125, 12, 125, 12, 125, 1, 125, 125, 125, 13, 125, 125, 2, 3, 125,
		125, 14, 15, 125, 125, 125, 125, 0, 1, 0, 1, 125, 125, 125, 1, 2,
		125, 125, 4, 125, 125, 125, 125, 0, 1, 0, 1, 0, 1, 125, 125, 125, 0,
		125, 0, 125, 125, 0, 1, 125, 125, 0, 1, 0, 1, 128, 129, 128, 129,
		131, 131, 132, 132, 153, 8, 9, 8, 0, 165, 125, 2, 0, 0, 125, 1, 125,
		125, 183, 125, 125, 185, 125, 125, 189, 125, 125, 125, 190, 125, 125,
		125, 191, 125, 125, 125, 193, 125, 125, 125, 194, 125, 125, 125, 125,
		195, 125, 125, 125, 197, 125, 125, 199, 125, 125, 125, 202, 125, 203,
		203, 125, 205, 125, 125, 125, 206, 125, 125, 212, 125, 125, 125, 212,
		212, 125, 125, 213, 125, 125, 125, 0, 0, 1, 125, 214, 125, 125, 125,
		214, 214, 125, 125, 197, 125, 125, 125, 218, 125, 125, 125, 219, 125,
		125, 125, 220, 125, 125, 125, 185, 125, 125, 125, 0, 4, 8, 125, 1, 5,
		9, 125, 2, 6, 10, 125, 3, 7, 11, 125, 0, 4, 8, 12, 1, 5, 9, 13, 2, 6,
		10, 14, 3, 7, 125, 15, 125, 125, 125, 6, 125, 125, 49, 125, 14, 14,
		125, 125, 4, 5, 8, 125, 6, 7, 6, 7, 9, 125, 125, 125, 154, 155, 154,
		156, 0, 23, 1, 24, 4, 25, 5, 26, 6, 27, 20, 28
	},
	/* rix: root block index, bit-packed */
	{
		0, 0, 52, 8, 0, 1, 72, 3, 53, 88, 3, 54, 24, 0, 2, 168, 0, 11, 188,
		133, 2, 184, 128, 11, 208, 0, 3, 232, 0, 15, 56, 0, 4, 72, 0, 5, 216,
		128, 5, 224, 128, 15, 96, 0, 12, 165, 132, 6, 112, 83, 76, 0, 129,
		23, 156, 5, 18, 104, 131, 138, 112, 0, 7, 40, 129, 16, 48, 129, 19,
		16, 209, 64, 200, 128, 12, 120, 128, 7, 128, 128, 8, 144, 0, 36, 152,
		0, 10, 48, 2, 20, 72, 1, 21, 80, 130, 21, 96, 65, 92, 212, 133, 105,
		253, 195, 93, 136, 3, 24, 203, 135, 138, 168, 136, 138, 168, 136,
		138, 168, 136, 138, 217, 182, 121, 168, 136, 138, 168, 136, 138, 168,
		136, 138, 168, 136, 55, 168, 88, 65, 168, 136, 138, 12, 86, 78, 168,
		136, 24, 45, 133, 138, 225, 134, 138, 168, 136, 138, 228, 133, 138,
		168, 136, 138, 20, 134, 138, 168, 136, 138, 168, 136, 138, 168, 136,
		138, 168, 136, 138, 168, 136, 138, 168, 248, 105, 168, 88, 129, 168,
		136, 138, 135, 136, 138, 168, 248, 117, 168, 88, 118, 168, 136, 138,
		168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136,
		138, 168, 8, 120, 164, 117, 120, 172, 229, 120, 180, 133, 119, 168,
		136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138,
		168, 130, 138, 168, 136, 22, 168, 136, 138, 245, 83, 121, 112, 129,
		17, 144, 129, 25, 72, 82, 84, 168, 136, 138, 236, 181, 125, 168, 88,
		130, 168, 136, 138, 141, 133, 138, 56, 2, 26, 168, 1, 27, 176, 2, 57,
		184, 1, 28, 181, 86, 66, 5, 132, 28, 208, 129, 29, 205, 164, 108, 44,
		214, 78, 168, 216, 132, 108, 56, 126, 168, 184, 118, 69, 132, 37,
		247, 6, 38, 53, 132, 38, 168, 88, 88, 167, 247, 61, 224, 129, 30,
		133, 132, 138, 93, 4, 31, 53, 21, 111, 233, 134, 138, 28, 182, 126,
		213, 212, 77, 168, 216, 84, 36, 6, 39, 168, 136, 39, 168, 136, 138,
		168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 120, 114, 168, 248,
		111, 168, 136, 138, 143, 136, 138, 168, 136, 138, 168, 136, 138, 168,
		136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138,
		168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136,
		138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 24, 132, 168,
		136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138,
		168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136,
		138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168,
		136, 138, 44, 248, 137, 168, 136, 138, 240, 130, 138, 168, 136, 47,
		168, 136, 138, 168, 136, 138, 173, 4, 48, 248, 1, 32, 176, 83, 70,
		168, 136, 138, 244, 133, 138, 168, 136, 138, 168, 136, 138, 148, 133,
		138, 231, 131, 32, 16, 130, 33, 238, 131, 57, 211, 247, 106, 184,
		131, 43, 8, 211, 70, 16, 131, 49, 128, 2, 50, 61, 212, 66, 215, 51,
		128, 224, 2, 44, 92, 216, 65, 77, 132, 40, 85, 4, 41, 101, 133, 41,
		167, 86, 71, 173, 87, 73, 32, 130, 34, 141, 132, 138, 125, 84, 80,
		61, 5, 60, 160, 211, 129, 168, 136, 60, 189, 134, 138, 160, 130, 138,
		55, 135, 138, 245, 132, 138, 168, 216, 85, 168, 136, 138, 168, 136,
		138, 168, 136, 138, 114, 248, 114, 168, 40, 133, 168, 136, 138, 151,
		136, 138, 68, 198, 100, 84, 198, 101, 13, 85, 81, 100, 198, 92, 48,
		3, 51, 168, 136, 138, 252, 69, 123, 168, 136, 138, 29, 69, 96, 168,
		136, 138, 71, 120, 117, 168, 136, 138, 11, 136, 138, 108, 134, 138,
		168, 136, 138, 128, 83, 82, 168, 136, 138, 116, 214, 79, 168, 216,
		73, 79, 135, 58, 168, 136, 138, 127, 136, 46, 168, 136, 50, 109, 5,
		61, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168,
		136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138,
		87, 136, 138, 168, 40, 119, 168, 136, 138, 161, 87, 85, 23, 135, 138,
		243, 183, 127, 168, 136, 138, 19, 136, 138, 144, 134, 44, 7, 7, 45,
		15, 135, 45, 168, 136, 138, 31, 135, 138, 168, 136, 138, 168, 136,
		138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168,
		136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138,
		168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136,
		138, 168, 136, 138, 51, 120, 138, 168, 136, 138, 168, 136, 138, 168,
		136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138,
		168, 136, 138, 128, 246, 115, 136, 118, 116, 195, 134, 138, 58, 136,
		138, 52, 86, 87, 168, 136, 138, 168, 216, 87, 168, 136, 138, 187,
		135, 138, 120, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138,
		168, 136, 138, 168, 136, 138, 168, 136, 138, 60, 134, 138, 56, 195,
		103, 168, 136, 138, 168, 136, 138, 181, 20, 134, 189, 100, 134, 209,
		134, 138, 168, 136, 138, 168, 136, 138, 195, 135, 138, 168, 136, 138,
		168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136,
		138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 168,
		136, 138, 168, 136, 138, 168, 136, 138, 168, 136, 138, 0, 0, 0
	},
	/* root: root entries, bit-packed */
	{
		8, 0, 144, 0, 0, 10, 0, 176, 0, 0, 12, 0, 208, 0, 0, 14, 0, 240, 0,
		0, 23, 0, 128, 1, 0, 25, 0, 160, 1, 0, 27, 0, 192, 1, 0, 29, 0, 224,
		1, 0, 31, 0, 0, 2, 0, 33, 0, 32, 2, 0, 35, 0, 64, 2, 0, 37, 0, 96, 2,
		0, 67, 0, 48, 4, 0, 67, 0, 48, 4, 0, 67, 0, 48, 4, 0, 67, 0, 48, 4,
		0, 68, 0, 64, 4, 0, 68, 0, 64, 4, 0, 68, 0, 64, 4, 0, 68, 0, 64, 4,
		0, 80, 0, 16, 5, 0, 82, 0, 48, 5, 0, 84, 0, 80, 5, 4, 87, 0, 128, 5,
		4, 127, 0, 0, 8, 0, 129, 0, 32, 8, 0, 131, 0, 64, 8, 0, 133, 0, 96,
		8, 7, 154, 0, 176, 9, 11, 157, 0, 224, 9, 0, 159, 0, 0, 10, 12, 163,
		0, 64, 10, 12, 167, 0, 128, 10, 0, 169, 0, 160, 10, 12, 173, 0, 224,
		10, 12, 177, 0, 32, 11, 12, 181, 0, 80, 11, 0, 181, 0, 80, 11, 0,
		181, 0, 80, 11, 0, 181, 0, 80, 11, 0, 182, 0, 96, 11, 0, 182, 0, 96,
		11, 0, 182, 0, 96, 11, 0, 182, 0, 96, 11, 0, 207, 0, 0, 13, 0, 209,
		0, 32, 13, 0, 211, 0, 64, 13, 0, 213, 0, 96, 13, 9, 130, 1, 48, 24,
		0, 132, 1, 80, 24, 22, 136, 1, 144, 24, 0, 138, 1, 176, 24, 0, 167,
		1, 128, 26, 0, 169, 1, 160, 26, 0, 171, 1, 192, 26, 0, 173, 113, 241,
		26, 24, 139, 2, 176, 40, 0, 139, 2, 176, 40, 0, 139, 2, 176, 40, 0,
		139, 2, 176, 40, 0, 14, 3, 224, 48, 0, 14, 3, 224, 48, 0, 14, 3, 224,
		48, 0, 14, 3, 224, 48, 0, 15, 3, 0, 49, 0, 17, 3, 32, 49, 0, 19, 3,
		64, 49, 0, 21, 35, 131, 49, 51, 30, 3, 240, 49, 0, 32, 3, 16, 50, 0,
		34, 3, 48, 50, 0, 36, 67, 19, 52, 0, 66, 3, 48, 52, 0, 68, 3, 80, 52,
		0, 70, 3, 112, 52, 0, 72, 3, 144, 52, 0, 87, 3, 128, 53, 0, 89, 227,
		209, 53, 39, 94, 3, 2, 54, 32, 98, 3, 66, 54, 56, 116, 3, 64, 55, 0,
		116, 3, 64, 55, 0, 116, 3, 64, 55, 0, 116, 3, 64, 55, 0, 69, 16, 80,
		4, 1, 69, 16, 80, 4, 1, 69, 16, 80, 4, 1, 69, 16, 80, 4, 1, 71, 16,
		112, 4, 1, 71, 16, 112, 4, 1, 71, 16, 112, 4, 1, 71, 16, 112, 4, 1,
		90, 80, 160, 5, 5, 90, 80, 160, 5, 5, 90, 80, 160, 5, 5, 90, 80, 160,
		5, 5, 140, 81, 208, 24, 5, 142, 1, 240, 24, 5, 144, 1, 16, 25, 0,
		146, 1, 48, 25, 0, 13, 83, 208, 48, 5, 13, 83, 208, 48, 5, 13, 83,
		208, 48, 5, 13, 83, 208, 48, 5, 91, 96, 48, 6, 6, 107, 96, 48, 7, 6,
		123, 0, 192, 7, 0, 125, 0, 224, 7, 0, 183, 96, 240, 11, 6, 199, 0,
		128, 12, 0, 201, 0, 160, 12, 0, 203, 208, 208, 12, 13, 217, 96, 16,
		14, 6, 233, 96, 16, 15, 6, 249, 0, 160, 15, 0, 251, 48, 208, 15, 0,
		135, 128, 144, 8, 0, 137, 0, 144, 8, 0, 137, 0, 144, 8, 0, 137, 0,
		144, 8, 0, 138, 144, 208, 8, 9, 144, 0, 16, 9, 0, 146, 160, 80, 9,
		10, 152, 0, 144, 9, 0, 254, 224, 112, 16, 15, 44, 1, 145, 19, 17, 74,
		33, 129, 21, 19, 99, 65, 49, 23, 21, 23, 226, 177, 33, 30, 31, 242,
		65, 34, 32, 38, 2, 130, 34, 32, 42, 18, 226, 34, 32, 158, 226, 33,
		42, 30, 166, 226, 161, 42, 41, 173, 226, 17, 43, 30, 181, 226, 145,
		43, 30, 222, 226, 33, 46, 44, 232, 194, 226, 46, 45, 244, 2, 98, 47,
		32, 248, 2, 162, 47, 39, 220, 228, 1, 78, 30, 228, 228, 129, 78, 41,
		235, 228, 241, 78, 30, 243, 228, 113, 79, 30, 108, 2, 226, 38, 32,
		112, 226, 65, 39, 30, 120, 226, 193, 39, 30, 128, 2, 34, 40, 32, 140,
		2, 226, 40, 30, 146, 130, 66, 41, 40, 150, 2, 130, 41, 32, 154, 2,
		194, 41, 32, 189, 2, 242, 43, 32, 193, 2, 50, 44, 32, 197, 2, 114,
		44, 32, 201, 2, 178, 44, 32, 205, 2, 242, 44, 32, 209, 2, 50, 45, 32,
		213, 162, 98, 45, 42, 215, 178, 178, 45, 41, 134, 3, 130, 56, 32,
		138, 3, 194, 56, 32, 142, 3, 2, 57, 32, 146, 3, 66, 57, 32, 150, 3,
		130, 57, 32, 154, 3, 194, 57, 32, 158, 3, 2, 58, 32, 162, 147, 83,
		58, 32, 167, 3, 146, 58, 32, 171, 3, 210, 58, 32, 175, 3, 18, 59, 32,
		179, 3, 82, 59, 32, 198, 3, 130, 60, 32, 202, 3, 194, 60, 32, 206, 3,
		2, 61, 32, 210, 3, 66, 61, 59, 214, 3, 130, 61, 32, 218, 3, 194, 61,
		32, 222, 3, 2, 62, 32, 226, 3, 66, 62, 32, 155, 4, 210, 73, 32, 159,
		100, 20, 74, 32, 163, 100, 84, 74, 70, 167, 4, 146, 74, 32, 202, 4,
		194, 76, 30, 208, 132, 34, 77, 40, 212, 4, 98, 77, 32, 216, 4, 162,
		77, 32, 48, 34, 2, 36, 0, 65, 50, 114, 36, 36, 77, 82, 18, 37, 0, 82,
		98, 114, 38, 0, 9, 164, 162, 64, 42, 11, 164, 194, 64, 42, 13, 164,
		226, 64, 42, 15, 164, 2, 65, 42, 68, 164, 82, 68, 42, 70, 164, 114,
		68, 42, 72, 164, 146, 68, 42, 74, 164, 178, 68, 32, 251, 164, 194,
		79, 42, 253, 164, 226, 79, 42, 255, 164, 2, 80, 42, 1, 165, 34, 80,
		42, 3, 165, 66, 80, 42, 5, 165, 98, 80, 42, 7, 165, 130, 80, 42, 9,
		133, 180, 80, 63, 83, 165, 66, 85, 42, 85, 165, 98, 85, 42, 87, 165,
		130, 85, 42, 89, 165, 162, 85, 42, 91, 165, 194, 85, 42, 93, 165,
		226, 85, 42, 95, 165, 2, 86, 42, 97, 149, 67, 86, 42, 101, 165, 98,
		86, 42, 103, 165, 130, 86, 42, 105, 165, 162, 86, 42, 107, 165, 194,
		86, 42, 124, 165, 210, 87, 42, 126, 165, 242, 87, 42, 128, 165, 18,
		88, 42, 130, 165, 50, 88, 42, 132, 165, 82, 88, 42, 134, 165, 114,
		88, 42, 136, 5, 149, 88, 80, 138, 5, 181, 88, 80, 155, 165, 194, 89,
		42, 157, 165, 226, 89, 42, 159, 5, 5, 90, 80, 161, 5, 37, 90, 80,
		163, 165, 66, 90, 42, 165, 165, 98, 90, 42, 167, 165, 130, 90, 42,
		169, 5, 165, 90, 42, 171, 165, 194, 90, 42, 173, 165, 226, 90, 42,
		175, 165, 2, 91, 42, 177, 165, 34, 91, 42, 63, 166, 2, 100, 42, 65,
		166, 34, 100, 42, 67, 166, 66, 100, 42, 69, 166, 98, 100, 42, 71,
		166, 130, 100, 42, 73, 166, 162, 100, 42, 75, 166, 194, 100, 42, 77,
		166, 226, 100, 42, 97, 166, 34, 102, 42, 99, 166, 66, 102, 42, 101,
		166, 98, 102, 42, 103, 166, 130, 102, 42, 36, 167, 82, 114, 42, 38,
		7, 117, 114, 42, 40, 167, 146, 114, 42, 42, 7, 181, 114, 42, 44, 167,
		210, 114, 42, 46, 7, 245, 114, 80, 48, 167, 21, 115, 90, 50, 135, 68,
		115, 103, 142, 167, 242, 120, 42, 144, 167, 18, 121, 65, 147, 167,
		66, 121, 42, 149, 167, 98, 121, 65, 152, 167, 146, 121, 42, 154, 23,
		196, 121, 42, 157, 167, 226, 121, 42, 159, 247, 54, 122, 80, 164,
		167, 82, 122, 42, 166, 167, 114, 122, 65, 169, 167, 162, 122, 42,
		171, 167, 194, 122, 65, 23, 169, 130, 145, 42, 25, 169, 162, 145, 42,
		27, 169, 194, 145, 42, 29, 169, 226, 145, 42, 31, 169, 2, 146, 42,
		33, 169, 34, 146, 42, 35, 169, 66, 146, 42, 37, 169, 98, 146, 42,
		117, 3, 115, 55, 32, 121, 3, 178, 55, 32, 125, 3, 242, 55, 32, 129,
		147, 67, 56, 32, 74, 5, 195, 84, 42, 77, 165, 226, 84, 42, 79, 165,
		2, 85, 42, 81, 165, 34, 85, 42, 74, 83, 179, 52, 0, 76, 99, 3, 53, 0,
		81, 115, 51, 53, 55, 85, 3, 96, 53, 0, 13, 149, 3, 81, 73, 19, 149,
		100, 81, 74, 26, 165, 178, 81, 42, 28, 165, 210, 81, 75, 183, 163,
		131, 59, 32, 186, 3, 194, 59, 32, 190, 3, 2, 60, 32, 194, 3, 66, 60,
		32, 236, 21, 228, 94, 65, 240, 21, 36, 95, 65, 244, 21, 100, 95, 65,
		248, 21, 164, 95, 65, 0, 22, 36, 96, 65, 4, 22, 100, 96, 65, 8, 22,
		164, 96, 65, 12, 22, 228, 96, 65, 28, 22, 228, 97, 65, 32, 22, 36,
		98, 65, 36, 22, 100, 98, 65, 40, 22, 164, 98, 65, 154, 22, 196, 105,
		65, 158, 22, 4, 106, 65, 162, 22, 68, 106, 65, 166, 22, 132, 106, 65,
		170, 22, 196, 106, 65, 174, 22, 4, 107, 65, 178, 22, 68, 107, 65,
		182, 22, 132, 107, 65, 28, 24, 228, 129, 87, 31, 24, 20, 130, 65, 35,
		24, 84, 130, 65, 39, 24, 148, 130, 65, 168, 24, 164, 138, 65, 172, 8,
		248, 138, 128, 178, 24, 68, 139, 65, 182, 24, 132, 139, 65, 198, 24,
		132, 140, 65, 202, 8, 216, 140, 128, 208, 24, 36, 141, 65, 212, 24,
		100, 141, 65, 222, 24, 4, 142, 65, 226, 24, 68, 142, 65, 230, 24,
		132, 142, 65, 234, 24, 196, 142, 65, 122, 25, 196, 151, 65, 126, 105,
		40, 152, 135, 133, 25, 116, 152, 65, 137, 105, 216, 152, 135, 126,
		84, 68, 72, 69, 138, 244, 241, 72, 32, 145, 4, 50, 73, 32, 149, 20,
		146, 73, 32, 109, 245, 228, 86, 42, 111, 165, 2, 87, 42, 113, 165,
		34, 87, 42, 115, 165, 66, 87, 42, 208, 7, 21, 125, 114, 211, 39, 87,
		125, 65, 215, 167, 130, 125, 42, 217, 7, 165, 125, 90, 132, 8, 85,
		136, 80, 134, 8, 117, 136, 80, 136, 136, 164, 136, 65, 140, 24, 228,
		136, 65, 19, 107, 85, 177, 80, 22, 107, 133, 177, 80, 25, 107, 181,
		177, 80, 28, 107, 229, 177, 80, 33, 107, 53, 178, 80, 36, 107, 101,
		178, 80, 39, 107, 149, 178, 80, 42, 107, 197, 178, 80, 47, 107, 21,
		179, 80, 50, 107, 69, 179, 80, 53, 107, 117, 179, 80, 56, 107, 165,
		179, 80, 112, 168, 21, 135, 65, 115, 232, 103, 135, 65, 120, 248,
		231, 135, 65, 128, 24, 36, 136, 65, 148, 202, 117, 169, 92, 154, 90,
		230, 169, 102, 162, 202, 85, 170, 92, 168, 202, 181, 170, 92, 199,
		22, 214, 108, 97, 211, 38, 134, 109, 99, 218, 54, 198, 109, 99, 222,
		70, 38, 110, 99, 228, 54, 102, 110, 99, 232, 102, 164, 110, 99, 236,
		102, 228, 110, 70, 240, 86, 70, 111, 101, 4, 87, 134, 112, 101, 12,
		87, 6, 113, 102, 20, 87, 134, 113, 101, 28, 87, 6, 114, 101, 219, 55,
		215, 125, 115, 223, 55, 23, 126, 115, 227, 55, 87, 126, 89, 231, 71,
		183, 126, 116, 252, 55, 231, 127, 115, 0, 56, 39, 128, 115, 4, 56,
		103, 128, 89, 8, 40, 167, 128, 90, 11, 120, 231, 128, 116, 18, 56,
		71, 129, 65, 22, 168, 114, 129, 65, 25, 168, 162, 129, 65, 43, 136,
		215, 130, 121, 47, 168, 71, 131, 123, 56, 24, 164, 131, 65, 60, 24,
		228, 131, 65, 174, 90, 24, 171, 133, 180, 90, 120, 171, 133, 186,
		186, 6, 172, 107, 198, 58, 135, 172, 160, 213, 201, 88, 157, 140,
		213, 201, 88, 157, 140, 213, 201, 88, 157, 140, 213, 201, 88, 157,
		140, 110, 219, 9, 183, 157, 114, 219, 73, 183, 157, 118, 219, 137,
		183, 157, 122, 219, 201, 183, 157, 16, 0, 16, 1, 0, 18, 0, 48, 1, 0,
		20, 0, 80, 1, 0, 22, 0, 48, 0, 0, 39, 0, 128, 2, 0, 41, 0, 160, 2, 0,
		43, 0, 192, 2, 0, 3, 0, 208, 2, 0, 46, 0, 240, 2, 0, 48, 0, 16, 3, 0,
		50, 0, 48, 3, 0, 3, 0, 64, 3, 0, 53, 0, 96, 3, 0, 55, 0, 128, 3, 0,
		57, 0, 160, 3, 0, 3, 0, 176, 3, 0, 60, 0, 208, 3, 0, 62, 0, 240, 3,
		0, 64, 0, 16, 4, 0, 3, 0, 32, 4, 0, 132, 2, 80, 40, 0, 134, 2, 112,
		40, 0, 136, 82, 144, 40, 5, 3, 0, 160, 40, 39, 182, 145, 209, 27, 26,
		0, 2, 16, 32, 0, 3, 0, 32, 32, 3, 4, 2, 80, 32, 27, 24, 116, 146, 65,
		39, 26, 116, 178, 65, 39, 28, 116, 210, 65, 39, 3, 0, 224, 65, 42,
		54, 138, 130, 163, 147, 58, 74, 57, 0, 0, 59, 202, 195, 163, 60, 61,
		90, 89, 164, 150, 2, 164, 50, 64, 42, 4, 164, 82, 64, 42, 6, 164,
		114, 64, 42, 3, 0, 128, 64, 42, 117, 165, 98, 87, 42, 119, 165, 130,
		87, 42, 121, 165, 162, 87, 42, 123, 165, 50, 0, 0, 180, 167, 82, 123,
		42, 182, 7, 117, 123, 90, 184, 167, 146, 123, 42, 186, 7, 53, 0, 0,
		88, 169, 146, 149, 80, 90, 137, 196, 149, 114, 3, 0, 224, 149, 65,
		96, 105, 72, 150, 135, 131, 202, 101, 168, 156, 136, 202, 181, 168,
		156, 141, 122, 229, 168, 158, 144, 250, 57, 0, 0, 58, 135, 214, 115,
		73, 64, 151, 134, 116, 106, 76, 167, 210, 116, 42, 78, 7, 53, 0, 0,
		192, 7, 39, 124, 112, 196, 7, 103, 124, 89, 200, 23, 183, 124, 113,
		206, 39, 55, 0, 0, 75, 41, 215, 148, 114, 79, 25, 20, 149, 65, 3, 0,
		48, 149, 80, 84, 25, 100, 149, 65, 104, 41, 167, 150, 114, 108, 25,
		228, 150, 65, 3, 0, 0, 151, 136, 113, 25, 52, 151, 65, 224, 26, 58,
		174, 161, 230, 42, 154, 174, 163, 235, 106, 213, 174, 84, 241, 58,
		55, 0, 0, 3, 0, 240, 133, 65, 97, 24, 52, 134, 65, 101, 24, 116, 134,
		65, 105, 8, 53, 0, 0, 3, 0, 96, 99, 84, 58, 166, 178, 99, 42, 60,
		166, 210, 99, 42, 62, 166, 50, 0, 0, 135, 167, 130, 120, 80, 137,
		167, 165, 120, 90, 139, 167, 194, 120, 65, 3, 0, 224, 122, 42, 175,
		7, 5, 123, 90, 177, 167, 37, 123, 42, 179, 167, 50, 0, 0, 171, 180,
		242, 74, 43, 3, 0, 48, 75, 43, 183, 180, 178, 75, 43, 191, 180, 130,
		63, 42, 249, 163, 162, 63, 42, 251, 163, 194, 63, 42, 253, 163, 50,
		0, 0, 3, 0, 80, 89, 42, 150, 165, 114, 89, 42, 152, 165, 146, 89, 42,
		154, 165, 50, 0, 0, 3, 0, 176, 47, 46, 254, 242, 50, 0, 0, 3, 0, 16,
		48, 48, 3, 3, 83, 48, 49, 10, 147, 242, 65, 61, 3, 0, 48, 0, 0, 35,
		164, 66, 66, 62, 39, 244, 147, 66, 63, 43, 244, 19, 137, 65, 147, 24,
		84, 137, 65, 151, 24, 52, 0, 0, 153, 24, 52, 0, 0, 155, 8, 245, 88,
		80, 144, 5, 21, 89, 80, 3, 0, 32, 89, 42, 147, 165, 66, 89, 42, 3, 0,
		32, 133, 80, 83, 24, 84, 133, 114, 87, 24, 148, 133, 85, 3, 0, 176,
		133, 84, 3, 0, 0, 97, 84, 20, 150, 53, 0, 0, 3, 0, 96, 97, 90, 23,
		166, 133, 97, 65, 26, 22, 4, 132, 84, 68, 72, 133, 132, 84, 76, 200,
		231, 132, 65, 80, 24, 52, 0, 0, 3, 0, 0, 94, 88, 226, 133, 69, 94,
		88, 230, 133, 53, 0, 0, 3, 0, 128, 94, 65, 234, 21, 196, 137, 88,
		158, 136, 5, 138, 88, 162, 136, 53, 0, 0, 3, 0, 64, 138, 65, 166, 24,
		164, 139, 88, 188, 136, 229, 139, 88, 192, 136, 53, 0, 0, 3, 0, 32,
		140, 65, 196, 24, 180, 101, 90, 92, 166, 213, 101, 80, 3, 0, 224,
		101, 80, 95, 6, 5, 102, 80, 3, 0, 240, 116, 107, 85, 183, 182, 117,
		103, 97, 199, 54, 0, 0, 3, 0, 80, 118, 109, 105, 119, 246, 126, 117,
		242, 87, 87, 127, 118, 247, 7, 133, 127, 65, 250, 23, 52, 0, 0, 3, 0,
		0, 144, 130, 3, 0, 32, 144, 130, 4, 25, 100, 144, 130, 8, 25, 52, 0,
		0, 10, 9, 53, 147, 131, 52, 57, 56, 0, 0, 53, 25, 116, 147, 80, 56,
		169, 53, 0, 0, 57, 73, 56, 0, 0, 3, 0, 240, 100, 39, 80, 214, 53, 0,
		0, 83, 230, 101, 101, 79, 87, 230, 49, 0, 0, 3, 0, 112, 146, 39, 40,
		217, 53, 0, 0, 43, 233, 229, 146, 79, 47, 233, 49, 0, 0, 3, 0, 16,
		145, 85, 3, 0, 48, 145, 42, 20, 169, 82, 145, 42, 22, 169, 50, 0, 0,
		3, 0, 96, 167, 148, 3, 0, 112, 167, 148, 120, 74, 153, 167, 156, 123,
		202, 53, 0, 0, 148, 1, 48, 0, 0, 3, 0, 80, 25, 0, 150, 1, 112, 25, 6,
		159, 97, 48, 0, 0, 248, 86, 54, 0, 0, 3, 0, 192, 111, 99, 254, 54, 6,
		112, 99, 2, 55, 54, 0, 0, 134, 139, 120, 184, 136, 136, 139, 56, 0,
		0, 3, 0, 144, 184, 136, 138, 139, 56, 0, 0, 140, 139, 216, 184, 136,
		142, 139, 56, 0, 0, 3, 0, 240, 184, 136, 144, 139, 136, 32, 0, 9,
		194, 49, 0, 0, 11, 2, 48, 0, 0, 12, 210, 97, 33, 0, 3, 0, 48, 91, 42,
		180, 165, 50, 0, 0, 3, 0, 48, 0, 0, 181, 21, 116, 91, 80, 184, 21,
		244, 103, 42, 128, 166, 18, 104, 42, 3, 0, 32, 104, 42, 3, 0, 48,
		104, 80, 3, 0, 64, 104, 65, 134, 22, 132, 104, 80, 137, 6, 165, 104,
		80, 3, 0, 48, 0, 0, 3, 0, 112, 67, 67, 61, 116, 226, 67, 53, 63, 84,
		3, 68, 30, 3, 0, 48, 0, 0, 3, 0, 224, 92, 80, 207, 5, 5, 93, 80, 3,
		0, 16, 93, 85, 3, 0, 48, 93, 84, 3, 0, 112, 153, 90, 152, 25, 164,
		153, 90, 155, 25, 52, 0, 0, 3, 0, 48, 0, 0, 157, 89, 85, 166, 127, 3,
		0, 48, 0, 0, 107, 250, 55, 0, 0, 113, 106, 53, 167, 91, 116, 218,
		231, 147, 133, 65, 169, 37, 148, 86, 68, 169, 53, 0, 0, 3, 0, 48, 0,
		0, 69, 169, 50, 156, 138, 196, 185, 88, 156, 138, 198, 185, 120, 156,
		139, 3, 0, 48, 0, 0, 3, 0, 128, 156, 138, 201, 185, 168, 156, 138,
		203, 185, 200, 156, 139, 3, 0, 48, 0, 0, 3, 0, 64, 158, 142, 236,
		249, 56, 0, 0, 244, 249, 200, 159, 39, 253, 201, 51, 0, 0, 3, 0, 208,
		164, 151, 82, 122, 50, 0, 0, 3, 0, 48, 165, 30, 3, 0, 112, 165, 152,
		89, 154, 57, 0, 0, 3, 0, 48, 0, 0, 3, 0, 208, 68, 42, 78, 164, 242,
		68, 65, 81, 164, 50, 0, 0, 3, 0, 48, 0, 0, 3, 0, 144, 102, 42, 106,
		166, 178, 102, 72, 109, 166, 50, 0, 0, 3, 0, 48, 0, 0, 3, 0, 96, 148,
		42, 71, 169, 130, 148, 72, 74, 169, 50, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		240, 81, 48, 33, 5, 51, 82, 76, 38, 245, 51, 0, 0, 3, 0, 48, 0, 0, 3,
		0, 176, 104, 65, 141, 22, 244, 104, 65, 145, 22, 52, 0, 0, 3, 0, 48,
		0, 0, 3, 0, 176, 175, 86, 253, 10, 229, 175, 86, 0, 11, 53, 0, 0, 3,
		0, 48, 0, 0, 3, 0, 240, 153, 87, 160, 73, 69, 154, 84, 168, 73, 53,
		0, 0, 3, 0, 48, 0, 0, 3, 0, 128, 141, 90, 217, 168, 165, 141, 65,
		220, 24, 52, 0, 0, 3, 0, 48, 0, 0, 3, 0, 192, 172, 127, 210, 10, 106,
		173, 127, 220, 10, 58, 0, 0, 3, 0, 48, 0, 0, 3, 0, 112, 181, 136, 88,
		139, 152, 181, 136, 90, 139, 56, 0, 0, 3, 0, 48, 0, 0, 3, 0, 176,
		181, 136, 92, 139, 216, 181, 136, 94, 139, 56, 0, 0, 3, 0, 48, 0, 0,
		44, 182, 213, 98, 91, 46, 182, 53, 0, 0, 47, 6, 53, 0, 0, 3, 0, 32,
		84, 30, 3, 0, 96, 84, 42, 71, 165, 130, 84, 32, 3, 0, 48, 0, 0, 127,
		87, 54, 0, 0, 131, 167, 66, 120, 42, 133, 55, 54, 0, 0, 104, 2, 144,
		38, 0, 106, 2, 176, 38, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 108, 4,
		48, 0, 0, 3, 0, 48, 0, 0, 109, 4, 48, 0, 0, 110, 4, 240, 70, 0, 114,
		4, 48, 0, 0, 3, 0, 48, 0, 0, 115, 4, 48, 0, 0, 116, 4, 80, 71, 0,
		120, 4, 48, 0, 0, 3, 0, 48, 0, 0, 121, 4, 48, 0, 0, 122, 4, 176, 71,
		0, 73, 32, 176, 4, 2, 77, 0, 224, 4, 3, 3, 0, 48, 0, 0, 3, 0, 48, 0,
		0, 230, 3, 130, 62, 32, 234, 3, 194, 62, 32, 3, 0, 48, 0, 0, 3, 0,
		48, 0, 0, 209, 121, 34, 157, 60, 211, 121, 66, 157, 60, 3, 0, 48, 0,
		0, 3, 0, 48, 0, 0, 238, 163, 50, 0, 0, 3, 0, 48, 0, 0, 239, 163, 2,
		63, 42, 3, 0, 16, 63, 42, 254, 163, 242, 63, 42, 0, 164, 18, 64, 42,
		3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 86, 164, 114, 69, 42, 88, 164, 50, 0,
		0, 89, 164, 50, 0, 0, 3, 0, 48, 0, 0, 40, 181, 194, 82, 43, 48, 213,
		68, 83, 77, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 111, 183, 50, 119, 43,
		119, 231, 182, 119, 110, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 218, 201,
		179, 157, 60, 3, 0, 48, 0, 0, 3, 0, 192, 157, 65, 222, 217, 56, 0, 0,
		254, 201, 51, 0, 0, 255, 137, 8, 160, 60, 3, 0, 48, 0, 0, 3, 0, 16,
		160, 144, 45, 4, 244, 66, 64, 3, 0, 48, 0, 0, 3, 0, 16, 67, 65, 51,
		36, 52, 0, 0, 90, 20, 196, 69, 65, 94, 164, 242, 69, 65, 3, 0, 48, 0,
		0, 3, 0, 48, 0, 0, 117, 22, 116, 103, 65, 121, 22, 180, 103, 65, 3,
		0, 48, 0, 0, 3, 0, 48, 0, 0, 147, 134, 84, 105, 72, 151, 166, 130,
		105, 72, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 196, 69, 133, 92, 84, 204,
		5, 213, 92, 80, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 83, 139, 72, 181,
		136, 85, 139, 104, 181, 136, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 106,
		139, 184, 182, 136, 108, 139, 216, 182, 136, 3, 0, 48, 0, 0, 3, 0,
		48, 0, 0, 179, 169, 72, 155, 139, 181, 169, 104, 155, 139, 3, 0, 48,
		0, 0, 3, 0, 48, 0, 0, 183, 169, 136, 155, 139, 185, 169, 168, 155,
		139, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 187, 169, 200, 155, 139, 189,
		169, 232, 155, 139, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 191, 169, 8, 156,
		139, 193, 169, 40, 156, 139, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 205,
		169, 232, 156, 139, 207, 169, 8, 157, 139, 3, 0, 48, 0, 0, 3, 0, 48,
		0, 0, 22, 26, 233, 161, 146, 38, 26, 233, 162, 146, 3, 0, 48, 0, 0,
		3, 0, 48, 0, 0, 93, 170, 249, 165, 154, 3, 0, 48, 0, 0, 3, 0, 48, 0,
		0, 97, 186, 57, 166, 155, 126, 219, 9, 184, 157, 130, 219, 73, 184,
		157, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 180, 136, 68, 139, 88,
		180, 136, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 128, 180, 136, 73,
		139, 168, 180, 136, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 192, 176,
		165, 17, 11, 37, 177, 80, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 242, 3, 66,
		63, 32, 246, 3, 50, 0, 0, 3, 0, 48, 0, 0, 3, 0, 16, 70, 39, 3, 0, 32,
		70, 42, 99, 164, 50, 0, 0, 3, 0, 48, 0, 0, 3, 0, 224, 142, 65, 3, 0,
		0, 143, 129, 248, 24, 56, 0, 0, 3, 0, 48, 0, 0, 189, 167, 226, 123,
		80, 191, 167, 53, 0, 0, 3, 0, 48, 0, 0, 140, 5, 53, 0, 0, 3, 0, 208,
		88, 80, 142, 165, 50, 0, 0, 3, 0, 80, 151, 89, 119, 41, 151, 151, 42,
		3, 0, 48, 0, 0, 3, 0, 208, 180, 157, 79, 219, 57, 0, 0, 3, 0, 16,
		181, 136, 3, 0, 160, 91, 81, 191, 37, 21, 92, 83, 3, 0, 48, 0, 0, 3,
		0, 48, 0, 0, 146, 139, 56, 185, 136, 148, 139, 56, 0, 0, 3, 0, 48, 0,
		0, 3, 0, 48, 65, 42, 20, 164, 82, 65, 42, 3, 0, 48, 0, 0, 3, 0, 48,
		0, 0, 3, 0, 32, 69, 42, 83, 164, 66, 69, 65, 3, 0, 48, 0, 0, 3, 0,
		48, 0, 0, 3, 0, 16, 103, 42, 114, 166, 50, 103, 72, 3, 0, 48, 0, 0,
		3, 0, 48, 0, 0, 3, 0, 224, 102, 80, 111, 6, 53, 0, 0, 3, 0, 48, 0, 0,
		112, 6, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 192, 95, 65,
		254, 21, 52, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 192, 107,
		80, 189, 166, 50, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 240,
		177, 80, 32, 11, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 208,
		178, 80, 46, 11, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 16,
		176, 85, 3, 91, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 176,
		179, 85, 61, 91, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 160,
		107, 90, 187, 166, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		240, 154, 90, 176, 169, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3,
		0, 0, 153, 134, 148, 121, 56, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0,
		3, 0, 96, 180, 136, 71, 139, 56, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0,
		0, 3, 0, 176, 180, 136, 76, 139, 56, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48,
		0, 0, 3, 0, 224, 167, 157, 128, 122, 56, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		48, 0, 0, 4, 186, 56, 0, 0, 5, 186, 56, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		96, 70, 0, 103, 4, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 128, 70, 0, 105,
		4, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 192, 93, 65, 3, 0, 224, 93, 65, 3,
		0, 48, 0, 0, 3, 0, 48, 0, 0, 245, 106, 117, 175, 80, 3, 0, 48, 0, 0,
		3, 0, 192, 71, 0, 3, 0, 48, 0, 0, 3, 0, 208, 71, 0, 3, 0, 48, 0, 0,
		106, 4, 48, 0, 0, 3, 0, 48, 0, 0, 107, 4, 48, 0, 0, 3, 0, 0, 71, 0,
		3, 0, 48, 0, 0, 3, 0, 16, 71, 0, 3, 0, 48, 0, 0, 118, 4, 48, 0, 0, 3,
		0, 48, 0, 0, 119, 4, 48, 0, 0, 3, 0, 48, 76, 43, 199, 116, 52, 0, 0,
		3, 0, 48, 0, 0, 3, 0, 96, 65, 60, 23, 196, 51, 0, 0, 3, 0, 48, 0, 0,
		3, 0, 128, 175, 86, 250, 10, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 0, 99,
		92, 51, 198, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 176, 144, 92, 14, 201,
		53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 32, 158, 60, 3, 0, 48, 158, 60, 3, 0,
		48, 0, 0, 3, 0, 48, 0, 0, 95, 107, 106, 182, 167, 3, 0, 48, 0, 0, 3,
		0, 48, 0, 0, 3, 0, 80, 185, 39, 3, 0, 96, 185, 168, 3, 0, 48, 0, 0,
		3, 0, 48, 0, 0, 3, 0, 16, 65, 42, 18, 164, 50, 0, 0, 3, 0, 48, 0, 0,
		3, 0, 48, 0, 0, 3, 0, 176, 123, 42, 3, 0, 48, 0, 0, 3, 0, 192, 123,
		42, 3, 0, 48, 0, 0, 3, 0, 128, 83, 43, 60, 181, 50, 0, 0, 3, 0, 48,
		0, 0, 3, 0, 48, 0, 0, 3, 0, 160, 93, 80, 219, 5, 53, 0, 0, 3, 0, 48,
		0, 0, 3, 0, 48, 0, 0, 3, 0, 208, 103, 80, 126, 6, 53, 0, 0, 3, 0, 48,
		0, 0, 3, 0, 48, 0, 0, 3, 0, 80, 176, 80, 6, 11, 53, 0, 0, 3, 0, 48,
		0, 0, 3, 0, 48, 0, 0, 3, 0, 112, 176, 80, 8, 11, 53, 0, 0, 3, 0, 48,
		0, 0, 3, 0, 48, 0, 0, 3, 0, 160, 134, 125, 3, 0, 48, 0, 0, 3, 0, 48,
		0, 0, 108, 72, 53, 0, 0, 3, 0, 96, 160, 145, 14, 42, 57, 0, 0, 3, 0,
		48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 144, 176, 164, 11, 139, 56, 0, 0, 3,
		0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 100, 164, 50, 0, 0, 3,
		0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 103, 169, 53, 0, 0, 3,
		0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 0, 84, 78, 3, 0, 48, 0, 0, 3, 0,
		48, 0, 0, 3, 0, 48, 0, 0, 195, 246, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		48, 0, 0, 3, 0, 240, 179, 95, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		48, 0, 0, 82, 139, 56, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 191, 70,
		53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 186, 56, 0, 0, 3, 0, 48,
		0, 0, 3, 0, 112, 93, 86, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 177, 169,
		53, 0, 0, 3, 0, 48, 0, 0, 243, 106, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		0, 137, 90, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 139, 139, 56, 0, 0, 3, 0,
		48, 0, 0, 3, 0, 16, 185, 136, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 217,
		117, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 172, 153, 56, 0, 0, 3,
		0, 48, 0, 0, 3, 0, 48, 0, 0, 104, 139, 58, 0, 0, 3, 0, 48, 0, 0, 3,
		0, 48, 0, 0, 145, 202, 53, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3,
		0, 80, 70, 68, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		224, 107, 79, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		32, 155, 79, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		80, 108, 96, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		16, 180, 96, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0, 48, 0, 0, 3, 0,
		48, 0, 0, 0, 0, 0
	},
	/* row: row words, bit-packed */
	{
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 72, 0,
		64, 2, 0, 18, 0, 144, 0, 128, 4, 0, 124, 43, 64, 84, 1, 39, 2, 56,
		17, 192, 137, 0, 78, 4, 112, 34, 128, 19, 1, 124, 43, 224, 0, 0, 7,
		0, 56, 0, 192, 1, 0, 14, 0, 112, 0, 128, 111, 5, 136, 42, 0, 98, 0,
		16, 3, 128, 24, 0, 196, 0, 32, 6, 0, 49, 128, 111, 5, 136, 42, 224,
		3, 0, 31, 0, 248, 0, 192, 7, 0, 62, 0, 240, 1, 0, 108, 4, 72, 13, 64,
		106, 0, 82, 3, 144, 26, 128, 212, 0, 164, 6, 144, 141, 0, 214, 3,
		176, 30, 128, 245, 0, 172, 7, 96, 61, 0, 235, 1, 2, 16, 240, 8, 128,
		71, 0, 60, 2, 224, 17, 0, 143, 0, 120, 4, 128, 1, 2, 192, 18, 160,
		141, 128, 111, 9, 156, 107, 64, 84, 2, 171, 26, 16, 87, 192, 184, 2,
		74, 21, 96, 170, 128, 31, 16, 152, 32, 160, 66, 5, 223, 18, 240, 10,
		192, 183, 4, 188, 2, 48, 22, 128, 179, 0, 144, 5, 96, 69, 0, 45, 2,
		96, 17, 192, 94, 12, 18, 0, 112, 34, 128, 3, 0, 64, 12, 224, 3, 0,
		82, 3, 96, 61, 192, 35, 0, 18, 0, 112, 34, 128, 3, 0, 64, 12, 224, 3,
		0, 82, 3, 96, 61, 192, 35, 0, 18, 112, 112, 162, 131, 3, 28, 64, 236,
		224, 3, 7, 82, 59, 96, 253, 193, 35, 14, 18, 0, 112, 34, 128, 3, 0,
		64, 12, 224, 3, 0, 82, 3, 96, 61, 192, 35, 0, 228, 6, 32, 55, 128,
		209, 3, 140, 30, 192, 61, 0, 238, 1, 112, 15, 128, 123, 0, 220, 3,
		80, 28, 4, 247, 0, 136, 74, 160, 68, 9, 64, 2, 24, 61, 128, 19, 0,
		174, 1, 0, 134, 2, 107, 0, 124, 1, 192, 21, 5, 77, 8, 64, 10, 0, 185,
		0, 202, 21, 96, 46, 5, 84, 1, 164, 42, 64, 85, 10, 11, 3, 248, 13,
		128, 123, 22, 220, 179, 144, 23, 6, 247, 44, 184, 103, 129, 65, 11,
		19, 90, 104, 208, 66, 132, 26, 64, 177, 80, 138, 133, 80, 44, 140,
		162, 65, 110, 11, 114, 91, 88, 218, 130, 211, 22, 152, 182, 208, 180,
		6, 233, 44, 84, 103, 97, 58, 11, 212, 105, 136, 216, 2, 197, 22, 36,
		182, 48, 177, 6, 247, 0, 184, 7, 0, 96, 0, 1, 3, 80, 23, 64, 187, 0,
		104, 6, 112, 51, 0, 154, 57, 52, 12, 0, 96, 0, 1, 3, 80, 23, 64, 187,
		0, 104, 6, 112, 51, 0, 154, 57, 52, 12, 128, 95, 15, 252, 122, 56,
		14, 193, 112, 8, 220, 3, 0, 122, 8, 247, 0, 136, 62, 130, 29, 2, 198,
		17, 232, 23, 64, 191, 0, 212, 2, 128, 22, 128, 181, 4, 204, 5, 128,
		46, 0, 117, 41, 0, 24, 64, 192, 0, 212, 5, 208, 46, 0, 154, 1, 220,
		12, 128, 102, 18, 13, 3, 0, 24, 64, 192, 0, 212, 5, 208, 46, 0, 154,
		1, 220, 12, 128, 102, 18, 13, 3, 0, 24, 64, 192, 0, 212, 5, 208, 46,
		0, 154, 1, 220, 12, 128, 102, 14, 13, 3, 0, 24, 64, 192, 0, 212, 5,
		208, 46, 0, 154, 1, 220, 12, 128, 102, 14, 13, 3, 32, 64, 128, 0, 2,
		24, 118, 176, 185, 130, 213, 3, 204, 3, 225, 36, 0, 0, 1, 24, 8, 128,
		79, 0, 128, 2, 128, 16, 0, 133, 0, 204, 3, 162, 35, 0, 59, 65, 224,
		9, 2, 72, 16, 62, 130, 224, 18, 132, 150, 32, 40, 5, 98, 37, 16, 61,
		153, 184, 7, 132, 60, 32, 132, 2, 145, 20, 8, 143, 64, 136, 4, 34,
		36, 16, 37, 129, 24, 9, 4, 73, 32, 76, 2, 17, 15, 8, 168, 64, 204, 4,
		2, 38, 16, 79, 129, 144, 9, 132, 65, 32, 46, 2, 17, 19, 136, 168, 64,
		232, 4, 34, 39, 16, 52, 129, 176, 9, 4, 78, 32, 10, 2, 1, 17, 4, 139,
		32, 68, 4, 65, 34, 8, 27, 65, 224, 8, 194, 68, 16, 40, 130, 128, 15,
		8, 125, 64, 228, 3, 226, 31, 16, 71, 129, 168, 8, 130, 70, 16, 48,
		130, 144, 17, 132, 142, 32, 240, 4, 97, 31, 16, 253, 128, 224, 7,
		132, 63, 32, 26, 50, 113, 144, 137, 148, 64, 168, 4, 226, 38, 19, 68,
		129, 8, 8, 196, 60, 16, 78, 130, 0, 16, 137, 129, 72, 248, 4, 1, 40,
		8, 8, 65, 80, 8, 194, 60, 32, 78, 2, 1, 20, 8, 159, 64, 40, 4, 2, 33,
		16, 29, 65, 208, 8, 194, 78, 0, 120, 2, 80, 19, 4, 150, 32, 188, 4,
		193, 33, 16, 74, 153, 24, 10, 132, 81, 32, 32, 130, 96, 17, 132, 136,
		32, 72, 4, 97, 35, 8, 28, 65, 152, 8, 2, 69, 16, 232, 1, 129, 18,
		136, 129, 76, 16, 4, 34, 40, 16, 63, 129, 88, 8, 68, 66, 32, 42, 130,
		160, 17, 4, 140, 32, 100, 4, 161, 30, 8, 21, 65, 176, 7, 66, 70, 16,
		30, 50, 161, 148, 9, 158, 76, 240, 100, 226, 37, 16, 69, 129, 16, 8,
		4, 118, 40, 174, 67, 97, 29, 138, 187, 84, 216, 197, 98, 49, 23, 95,
		89, 248, 10, 134, 138, 22, 84, 132, 193, 132, 12, 188, 104, 232, 37,
		0, 47, 26, 95, 89, 248, 10, 134, 138, 22, 84, 132, 145, 22, 0, 172,
		0, 248, 1, 64, 110, 0, 114, 115, 48, 17, 0, 137, 0, 56, 4, 224, 21,
		128, 109, 0, 116, 5, 64, 110, 0, 114, 115, 48, 17, 0, 137, 0, 56, 4,
		224, 21, 128, 109, 0, 116, 5, 64, 14, 0, 70, 3, 192, 3, 64, 210, 0,
		230, 0, 112, 52, 0, 176, 0, 104, 3, 0, 44, 0, 218, 0, 96, 194, 67,
		19, 16, 240, 242, 160, 23, 132, 111, 9, 248, 12, 224, 105, 0, 206, 1,
		216, 14, 0, 39, 1, 58, 9, 208, 156, 2, 150, 109, 240, 108, 67, 57,
		27, 204, 217, 0, 26, 0, 116, 0, 220, 130, 80, 14, 8, 187, 66, 28, 22,
		98, 182, 16, 190, 133, 184, 18, 132, 230, 33, 140, 196, 177, 30, 8,
		17, 65, 196, 1, 162, 104, 16, 227, 128, 80, 61, 4, 239, 33, 240, 10,
		145, 122, 136, 224, 67, 144, 3, 130, 182, 16, 137, 133, 64, 44, 68,
		109, 33, 144, 6, 113, 7, 136, 158, 65, 188, 5, 34, 99, 16, 243, 130,
		216, 60, 196, 213, 56, 246, 5, 193, 30, 136, 17, 65, 244, 1, 162, 94,
		16, 112, 233, 232, 27, 196, 217, 60, 46, 246, 97, 177, 143, 138, 125,
		40, 12, 33, 243, 28, 238, 0, 81, 25, 196, 195, 32, 56, 199, 49, 55,
		142, 61, 112, 68, 141, 163, 60, 16, 254, 226, 40, 22, 71, 188, 56,
		218, 1, 2, 124, 136, 215, 67, 252, 139, 3, 93, 16, 192, 1, 200, 14,
		64, 214, 66, 176, 38, 162, 7, 0, 175, 5, 112, 173, 160, 107, 5, 108,
		1, 160, 60, 64, 229, 1, 52, 7, 96, 171, 17, 90, 141, 212, 106, 132,
		86, 35, 183, 26, 185, 213, 200, 173, 70, 110, 53, 82, 34, 136, 18,
		145, 48, 4, 224, 66, 0, 22, 42, 145, 144, 137, 131, 76, 46, 4, 96,
		161, 18, 9, 153, 56, 200, 196, 63, 8, 249, 129, 232, 207, 9, 132, 76,
		230, 99, 226, 31, 132, 254, 156, 136, 14, 32, 116, 37, 160, 3, 248,
		92, 201, 126, 16, 248, 3, 161, 159, 147, 7, 153, 236, 7, 65, 63, 39,
		175, 26, 137, 213, 136, 172, 70, 102, 53, 2, 171, 145, 18, 1, 184,
		106, 164, 85, 35, 37, 130, 40, 17, 68, 137, 32, 74, 4, 81, 34, 148,
		18, 161, 148, 8, 165, 68, 36, 37, 2, 40, 81, 74, 137, 32, 118, 160,
		210, 131, 21, 28, 176, 232, 128, 165, 68, 41, 37, 130, 240, 129, 74,
		15, 86, 120, 160, 146, 3, 22, 58, 140, 148, 8, 161, 68, 16, 37, 66,
		40, 17, 64, 137, 0, 74, 4, 129, 175, 150, 18, 65, 148, 8, 162, 68,
		16, 37, 130, 40, 17, 68, 137, 32, 74, 4, 145, 142, 22, 116, 180, 148,
		8, 162, 68, 16, 37, 130, 40, 17, 68, 190, 92, 184, 242, 82, 34, 152,
		18, 193, 148, 8, 166, 68, 0, 25, 138, 209, 80, 76, 134, 98, 52, 20,
		3, 31, 128, 247, 148, 192, 7, 224, 61, 37, 198, 0, 40, 70, 73, 51,
		76, 152, 97, 82, 32, 4, 2, 157, 32, 8, 225, 64, 8, 211, 0, 136, 70,
		73, 53, 76, 168, 97, 146, 12, 128, 97, 148, 60, 195, 68, 25, 38, 151,
		3, 176, 92, 9, 43, 0, 86, 81, 130, 249, 5, 125, 45, 192, 107, 129,
		94, 11, 90, 91, 216, 218, 130, 84, 22, 254, 32, 3, 32, 136, 255, 120,
		8, 13, 32, 104, 37, 68, 51, 25, 154, 9, 194, 0, 18, 102, 178, 46, 0,
		118, 153, 144, 0, 96, 4, 37, 34, 0, 8, 65, 73, 138, 0, 80, 84, 226,
		122, 128, 214, 151, 44, 0, 64, 1, 37, 13, 48, 97, 128, 137, 135, 0,
		58, 84, 2, 34, 147, 15, 153, 32, 3, 128, 24, 37, 206, 48, 89, 134,
		73, 48, 0, 142, 81, 34, 13, 19, 170, 1, 76, 173, 196, 106, 38, 85,
		51, 65, 15, 192, 121, 74, 212, 99, 146, 30, 147, 110, 0, 112, 163,
		228, 27, 38, 222, 48, 17, 15, 64, 120, 74, 200, 99, 50, 30, 147, 109,
		1, 108, 171, 196, 91, 0, 222, 42, 225, 22, 0, 183, 74, 100, 4, 32,
		163, 18, 40, 1, 64, 169, 100, 74, 0, 83, 42, 137, 18, 64, 148, 74,
		104, 4, 64, 163, 146, 107, 1, 92, 171, 68, 91, 0, 218, 42, 193, 22,
		0, 182, 74, 98, 4, 16, 163, 146, 110, 149, 100, 171, 68, 62, 0, 242,
		41, 73, 80, 65, 130, 102, 18, 4, 112, 159, 18, 252, 152, 244, 10, 64,
		87, 37, 187, 50, 225, 149, 201, 178, 32, 142, 5, 65, 44, 136, 101,
		121, 28, 203, 131, 88, 30, 200, 130, 48, 22, 68, 176, 32, 144, 229,
		97, 44, 143, 96, 121, 40, 11, 98, 88, 16, 202, 242, 72, 150, 199,
		176, 60, 132, 229, 129, 36, 0, 36, 149, 44, 9, 96, 73, 37, 73, 2, 72,
		82, 137, 56, 0, 100, 75, 3, 15, 15, 179, 64, 244, 150, 6, 30, 30,
		102, 129, 176, 74, 201, 85, 76, 180, 82, 178, 21, 19, 249, 0, 200,
		167, 36, 65, 38, 9, 42, 72, 208, 76, 130, 0, 238, 83, 130, 31, 147,
		189, 24, 104, 76, 230, 91, 2, 162, 18, 104, 5, 192, 17, 0, 106, 6,
		80, 51, 128, 246, 212, 244, 30, 194, 247, 16, 191, 135, 56, 61, 4,
		233, 33, 76, 15, 81, 122, 8, 212, 67, 124, 75, 64, 84, 2, 7, 3, 80,
		2, 0, 206, 0, 112, 6, 208, 20, 132, 165, 32, 8, 7, 65, 105, 8, 180,
		183, 129, 189, 13, 238, 109, 234, 128, 128, 156, 27, 243, 220, 172,
		236, 134, 15, 39, 118, 56, 153, 28, 132, 181, 0, 242, 128, 224, 46,
		142, 119, 113, 88, 158, 227, 242, 28, 97, 129, 232, 28, 132, 231, 32,
		156, 130, 195, 20, 156, 218, 231, 196, 62, 39, 247, 57, 98, 225, 240,
		10, 192, 41, 0, 78, 1, 160, 29, 132, 36, 0, 36, 7, 97, 57, 8, 24, 2,
		192, 16, 192, 169, 116, 50, 7, 112, 4, 0, 37, 0, 36, 1, 0, 9, 0, 72,
		0, 0, 2, 0, 229, 116, 130, 0, 224, 29, 29, 10, 1, 80, 8, 32, 244, 0,
		161, 7, 240, 4, 64, 39, 74, 72, 97, 34, 10, 147, 1, 33, 248, 9, 192,
		79, 37, 93, 130, 232, 146, 199, 206, 0, 116, 86, 146, 138, 29, 217,
		219, 216, 222, 70, 247, 54, 176, 69, 136, 45, 130, 189, 32, 238, 5,
		113, 215, 147, 223, 242, 96, 12, 68, 94, 61, 168, 240, 153, 125, 206,
		237, 115, 118, 159, 99, 4, 0, 7, 148, 60, 192, 100, 89, 0, 203, 42,
		65, 22, 0, 178, 74, 148, 5, 160, 172, 146, 27, 1, 220, 168, 4, 84, 0,
		160, 42, 73, 80, 137, 130, 126, 236, 243, 211, 40, 136, 70, 121, 68,
		11, 32, 90, 37, 210, 2, 144, 86, 137, 162, 0, 20, 85, 226, 35, 0, 31,
		149, 232, 8, 64, 71, 37, 59, 2, 216, 81, 9, 161, 0, 8, 85, 242, 35,
		128, 31, 149, 4, 9, 32, 72, 37, 199, 2, 56, 86, 137, 177, 0, 140, 85,
		50, 36, 128, 33, 149, 116, 10, 160, 83, 37, 158, 2, 240, 84, 9, 52,
		74, 128, 97, 34, 12, 19, 3, 33, 4, 232, 228, 89, 0, 207, 42, 129, 22,
		0, 180, 74, 18, 5, 144, 168, 18, 86, 1, 176, 170, 4, 71, 0, 56, 42,
		201, 17, 64, 142, 74, 6, 5, 48, 168, 146, 116, 1, 164, 171, 36, 56,
		60, 196, 2, 32, 86, 73, 176, 0, 130, 85, 50, 44, 128, 97, 149, 132,
		10, 32, 84, 37, 128, 2, 0, 84, 9, 174, 0, 112, 85, 2, 30, 136, 239,
		120, 48, 11, 128, 89, 37, 211, 2, 152, 86, 73, 179, 0, 154, 85, 226,
		44, 0, 103, 149, 212, 8, 160, 70, 37, 60, 2, 224, 81, 137, 141, 0,
		108, 84, 130, 57, 32, 204, 5, 229, 10, 32, 87, 37, 116, 2, 160, 83,
		137, 156, 0, 228, 84, 50, 39, 128, 57, 149, 252, 9, 224, 79, 37, 120,
		2, 192, 83, 137, 157, 0, 236, 84, 114, 39, 128, 59, 149, 248, 10,
		192, 87, 37, 192, 2, 0, 86, 201, 175, 0, 126, 85, 178, 41, 128, 77,
		149, 16, 169, 68, 6, 37, 49, 40, 169, 86, 137, 139, 0, 92, 84, 2, 35,
		0, 24, 149, 188, 8, 224, 69, 37, 144, 42, 113, 84, 201, 163, 74, 36,
		85, 50, 169, 146, 72, 149, 104, 170, 68, 73, 37, 2, 58, 153, 81, 137,
		165, 74, 40, 85, 82, 169, 18, 76, 149, 100, 170, 228, 82, 37, 82, 42,
		57, 84, 9, 162, 74, 24, 85, 178, 168, 146, 64, 149, 8, 170, 196, 80,
		37, 133, 42, 249, 84, 73, 157, 74, 218, 34, 36, 23, 161, 184, 8, 45,
		8, 103, 65, 56, 47, 3, 104, 25, 128, 203, 0, 102, 6, 16, 51, 0, 153,
		1, 84, 5, 96, 3, 8, 21, 64, 224, 0, 130, 5, 16, 58, 80, 114, 129, 18,
		12, 32, 68, 7, 66, 3, 37, 18, 64, 136, 64, 73, 6, 16, 40, 80, 50, 1,
		132, 248, 32, 188, 2, 32, 62, 8, 175, 0, 240, 60, 194, 231, 113, 56,
		143, 128, 128, 33, 8, 12, 117, 30, 135, 62, 4, 244, 193, 89, 7, 2,
		233, 64, 212, 129, 48, 58, 144, 250, 32, 152, 3, 226, 28, 16, 3, 64,
		40, 0, 194, 9, 16, 74, 128, 64, 176, 146, 129, 149, 24, 172, 164, 96,
		37, 48, 40, 121, 65, 73, 145, 74, 122, 4, 208, 163, 18, 45, 149, 120,
		169, 100, 75, 37, 92, 154, 121, 71, 201, 158, 74, 202, 82, 194, 167,
		146, 62, 205, 132, 163, 4, 28, 37, 27, 42, 57, 82, 137, 147, 134,
		158, 68, 196, 164, 161, 38, 17, 89, 105, 136, 74, 67, 85, 34, 130,
		25, 0, 85, 0, 166, 2, 224, 129, 146, 172, 64, 232, 9, 32, 79, 0, 96,
		2, 248, 18, 64, 154, 0, 212, 4, 64, 38, 128, 51, 1, 172, 9, 224, 77,
		0, 112, 2, 16, 19, 64, 153, 0, 204, 4, 192, 38, 0, 55, 1, 196, 9, 32,
		76, 0, 99, 2, 64, 19, 64, 155, 0, 56, 5, 64, 45, 0, 33, 1, 180, 22,
		128, 181, 0, 171, 69, 88, 45, 196, 105, 17, 78, 11, 209, 90, 0, 214,
		2, 172, 22, 97, 181, 16, 167, 69, 56, 45, 196, 102, 71, 44, 91, 164,
		217, 17, 213, 2, 52, 22, 96, 179, 35, 154, 29, 121, 60, 128, 227, 1,
		26, 15, 192, 120, 0, 204, 142, 100, 182, 232, 178, 35, 169, 5, 192,
		236, 200, 101, 71, 22, 11, 160, 88, 128, 197, 2, 40, 22, 64, 139, 0,
		88, 4, 8, 45, 2, 104, 17, 2, 9, 176, 71, 128, 46, 2, 68, 17, 224,
		240, 0, 133, 7, 8, 31, 192, 247, 0, 46, 99, 4, 25, 35, 203, 24, 69,
		198, 168, 50, 70, 146, 49, 162, 140, 209, 100, 140, 62, 83, 196, 153,
		34, 207, 20, 117, 166, 232, 52, 70, 160, 49, 18, 141, 81, 104, 140,
		116, 99, 116, 27, 163, 220, 24, 225, 198, 200, 55, 70, 187, 49, 234,
		141, 17, 111, 140, 30, 99, 196, 24, 35, 199, 24, 53, 198, 200, 54,
		70, 180, 49, 170, 141, 81, 103, 33, 56, 11, 113, 119, 128, 186, 3,
		232, 29, 0, 239, 0, 80, 7, 144, 58, 64, 204, 1, 102, 14, 208, 59, 0,
		222, 1, 236, 14, 64, 119, 0, 193, 5, 0, 46, 64, 228, 1, 32, 15, 192,
		58, 0, 213, 1, 188, 14, 160, 117, 0, 185, 5, 184, 45, 0, 111, 1, 116,
		11, 80, 68, 0, 20, 2, 108, 17, 64, 138, 0, 25, 4, 0, 34, 64, 28, 1,
		254, 14, 208, 119, 0, 193, 3, 0, 30, 96, 176, 0, 129, 5, 48, 44, 0,
		97, 1, 40, 9, 32, 73, 128, 75, 2, 84, 18, 64, 174, 0, 112, 5, 168,
		43, 192, 92, 1, 56, 14, 240, 113, 128, 142, 3, 44, 23, 0, 191, 0,
		251, 5, 200, 47, 64, 115, 1, 48, 14, 176, 113, 128, 140, 3, 40, 23,
		192, 227, 0, 26, 7, 96, 236, 145, 104, 145, 28, 11, 16, 89, 128, 117,
		3, 176, 27, 160, 221, 0, 4, 135, 232, 55, 196, 189, 33, 252, 13, 129,
		111, 136, 120, 67, 0, 28, 226, 223, 16, 243, 134, 144, 55, 4, 124, 1,
		230, 11, 16, 95, 128, 201, 31, 73, 62, 105, 171, 0, 92, 5, 232, 42,
		128, 87, 1, 24, 123, 36, 218, 35, 209, 34, 57, 22, 32, 178, 0, 155,
		57, 194, 204, 145, 102, 142, 50, 115, 180, 153, 17, 204, 140, 104,
		102, 36, 51, 35, 155, 41, 194, 76, 81, 102, 138, 52, 243, 178, 153,
		34, 204, 20, 101, 166, 72, 51, 47, 166, 41, 26, 77, 81, 105, 138, 72,
		83, 52, 155, 34, 216, 20, 201, 166, 40, 54, 69, 107, 29, 217, 251,
		136, 246, 0, 176, 7, 208, 61, 128, 237, 1, 132, 249, 72, 200, 69,
		110, 7, 104, 59, 0, 236, 0, 98, 7, 64, 112, 0, 127, 3, 0, 28, 0, 186,
		0, 185, 6, 16, 237, 209, 164, 33, 20, 14, 176, 112, 0, 67, 3, 92, 23,
		96, 186, 0, 212, 5, 240, 51, 64, 118, 1, 186, 11, 208, 111, 0, 124,
		3, 120, 23, 160, 214, 0, 182, 6, 8, 35, 192, 5, 1, 76, 8, 224, 89, 4,
		132, 3, 36, 28, 160, 208, 0, 192, 6, 136, 46, 128, 116, 1, 250, 12,
		0, 114, 0, 181, 34, 220, 27, 32, 222, 0, 243, 6, 216, 53, 192, 157,
		1, 160, 13, 192, 214, 162, 130, 3, 48, 28, 192, 224, 0, 7, 7, 112,
		46, 64, 117, 1, 158, 11, 144, 110, 0, 42, 3, 44, 25, 160, 201, 0,
		118, 6, 224, 50, 64, 150, 1, 182, 12, 224, 110, 0, 120, 3, 188, 27,
		128, 214, 0, 48, 6, 120, 49, 0, 225, 1, 6, 15, 80, 67, 0, 25, 39, 61,
		28, 192, 122, 0, 213, 75, 74, 30, 137, 113, 1, 146, 11, 112, 92, 128,
		80, 3, 124, 26, 0, 212, 0, 163, 6, 32, 53, 128, 168, 1, 102, 13, 32,
		95, 128, 207, 34, 48, 23, 192, 173, 8, 109, 69, 112, 43, 66, 91, 17,
		94, 13, 208, 106, 0, 87, 3, 196, 26, 64, 214, 0, 176, 6, 48, 113,
		146, 126, 1, 4, 13, 48, 104, 128, 68, 3, 28, 26, 64, 207, 0, 123, 6,
		8, 52, 192, 159, 1, 110, 13, 112, 229, 163, 128, 3, 8, 28, 64, 223,
		0, 244, 6, 168, 55, 0, 113, 148, 244, 246, 2, 53, 37, 190, 189, 8,
		225, 197, 110, 74, 117, 83, 186, 155, 210, 222, 148, 232, 166, 148,
		97, 128, 11, 3, 84, 24, 96, 194, 0, 26, 6, 192, 48, 128, 133, 1, 40,
		12, 176, 97, 0, 14, 3, 156, 23, 64, 189, 0, 207, 35, 65, 219, 203,
		219, 94, 220, 246, 210, 182, 23, 182, 189, 172, 237, 37, 108, 47, 96,
		123, 41, 33, 128, 121, 1, 214, 11, 128, 103, 132, 60, 35, 224, 25,
		33, 207, 8, 68, 94, 42, 242, 146, 145, 151, 142, 188, 244, 211, 37,
		159, 46, 37, 117, 9, 169, 75, 210, 4, 128, 38, 128, 60, 1, 224, 9,
		128, 75, 0, 91, 2, 236, 18, 32, 151, 0, 222, 4, 224, 38, 64, 56, 1,
		190, 9, 64, 80, 0, 129, 2, 28, 20, 160, 160, 0, 29, 5, 216, 40, 0,
		72, 1, 60, 10, 80, 77, 128, 105, 2, 212, 19, 96, 158, 0, 191, 4, 232,
		37, 128, 48, 1, 128, 9, 80, 78, 128, 113, 2, 160, 19, 192, 156, 0,
		11, 5, 72, 40, 128, 67, 1, 24, 10, 64, 82, 0, 145, 2, 156, 20, 160,
		164, 0, 36, 68, 16, 33, 66, 8, 17, 70, 136, 240, 59, 4, 223, 33, 212,
		25, 128, 206, 0, 216, 4, 176, 38, 0, 62, 1, 236, 9, 96, 76, 0, 98, 2,
		36, 19, 224, 152, 0, 236, 4, 80, 39, 192, 59, 1, 218, 9, 32, 81, 0,
		136, 2, 84, 20, 96, 162, 0, 43, 5, 72, 41, 128, 75, 1, 88, 10, 128,
		118, 35, 179, 27, 157, 221, 72, 171, 0, 33, 6, 248, 48, 64, 135, 1,
		68, 12, 0, 98, 0, 15, 3, 188, 253, 8, 238, 71, 114, 7, 152, 59, 128,
		237, 142, 104, 7, 80, 59, 0, 217, 1, 204, 14, 128, 19, 74, 152, 80,
		138, 132, 82, 37, 148, 84, 161, 180, 9, 37, 72, 40, 81, 66, 201, 20,
		74, 154, 80, 250, 132, 82, 38, 148, 38, 161, 116, 9, 37, 73, 40, 89,
		66, 9, 4, 71, 55, 56, 178, 193, 17, 13, 142, 150, 112, 148, 165, 35,
		44, 29, 133, 232, 8, 5, 71, 54, 59, 114, 216, 81, 206, 142, 102, 156,
		20, 227, 164, 239, 2, 192, 24, 224, 197, 0, 35, 78, 26, 58, 128, 208,
		1, 138, 14, 64, 116, 0, 226, 1, 12, 15, 160, 188, 0, 214, 5, 248,
		241, 145, 144, 143, 128, 124, 20, 100, 36, 86, 30, 125, 53, 73, 148,
		73, 70, 4, 240, 242, 81, 90, 143, 190, 124, 4, 102, 36, 214, 20, 189,
		166, 168, 53, 69, 174, 41, 66, 77, 209, 106, 138, 82, 83, 164, 154,
		34, 178, 38, 157, 50, 105, 147, 0, 153, 60, 122, 45, 0, 123, 1, 72,
		156, 228, 98, 38, 23, 51, 181, 152, 169, 197, 76, 198, 99, 42, 30,
		19, 121, 153, 180, 201, 164, 77, 166, 108, 50, 101, 147, 73, 159, 76,
		250, 100, 202, 39, 83, 62, 153, 236, 123, 116, 95, 36, 250, 30, 213,
		23, 201, 191, 71, 252, 61, 234, 47, 82, 51, 153, 154, 201, 196, 76,
		38, 102, 50, 61, 147, 233, 153, 76, 206, 100, 114, 38, 19, 63, 153,
		248, 201, 180, 79, 166, 125, 50, 249, 147, 201, 159, 76, 253, 100,
		234, 39, 211, 69, 153, 46, 202, 100, 81, 38, 139, 50, 101, 148, 41,
		163, 76, 24, 101, 194, 40, 19, 76, 153, 96, 202, 244, 82, 166, 151,
		50, 201, 148, 73, 166, 76, 49, 101, 138, 41, 83, 86, 1, 176, 10, 16,
		247, 163, 219, 29, 9, 236, 40, 109, 47, 113, 123, 129, 219, 139, 218,
		94, 52, 255, 2, 175, 23, 210, 189, 140, 238, 165, 181, 77, 171, 117,
		90, 237, 19, 107, 161, 78, 27, 117, 218, 167, 214, 74, 173, 118, 106,
		181, 79, 172, 165, 58, 109, 213, 105, 159, 54, 107, 101, 217, 43,
		213, 54, 105, 22, 171, 177, 89, 155, 213, 210, 236, 214, 227, 185,
		28, 223, 213, 120, 46, 198, 119, 97, 214, 42, 179, 87, 169, 109, 186,
		44, 22, 102, 181, 46, 187, 181, 216, 38, 197, 66, 45, 86, 74, 177,
		84, 90, 244, 194, 162, 87, 104, 191, 64, 11, 22, 200, 176, 61, 138,
		117, 49, 44, 138, 98, 135, 15, 83, 124, 88, 225, 197, 16, 47, 22,
		190, 48, 243, 133, 125, 79, 140, 124, 98, 119, 31, 211, 59, 89, 221,
		203, 240, 110, 214, 59, 46, 222, 117, 237, 142, 75, 119, 93, 193,
		229, 2, 110, 87, 228, 185, 32, 223, 197, 186, 179, 215, 145, 169, 14,
		173, 117, 102, 185, 61, 227, 45, 217, 109, 209, 116, 107, 86, 196,
		180, 45, 146, 161, 176, 76, 138, 102, 25, 28, 3, 226, 88, 28, 199,
		154, 88, 246, 247, 51, 193, 147, 245, 29, 13, 240, 102, 131, 61, 51,
		44, 89, 96, 209, 8, 107, 70, 201, 179, 75, 146, 73, 18, 173, 146,
		102, 114, 61, 171, 43, 25, 92, 209, 230, 106, 198, 113, 181, 143,
		175, 117, 156, 107, 185, 107, 248, 101, 219, 111, 91, 126, 221, 154,
		187, 134, 113, 181, 141, 175, 101, 156, 75, 185, 92, 30, 239, 210,
		120, 23, 99, 223, 68, 11, 247, 216, 166, 201, 54, 85, 54, 14, 178,
		80, 148, 133, 146, 172, 220, 186, 231, 216, 45, 215, 110, 57, 130,
		175, 245, 123, 237, 222, 107, 200, 230, 34, 54, 151, 191, 185, 240,
		205, 21, 111, 174, 100, 119, 21, 187, 43, 223, 93, 255, 166, 147, 55,
		29, 192, 187, 230, 221, 5, 95, 182, 249, 182, 197, 215, 237, 142, 99,
		121, 76, 27, 100, 88, 31, 197, 202, 88, 118, 198, 178, 36, 142, 41,
		49, 205, 139, 97, 83, 20, 83, 97, 217, 10, 203, 234, 152, 86, 200,
		180, 67, 142, 141, 177, 12, 145, 101, 138, 44, 67, 98, 90, 35, 189,
		22, 233, 149, 194, 50, 198, 190, 49, 246, 77, 180, 112, 162, 173,
		123, 172, 212, 100, 165, 42, 107, 7, 89, 42, 202, 82, 73, 246, 110,
		51, 120, 152, 193, 211, 12, 94, 102, 240, 54, 147, 135, 153, 60, 205,
		228, 101, 38, 111, 51, 122, 152, 209, 203, 140, 158, 102, 244, 54,
		163, 135, 25, 189, 204, 232, 105, 70, 79, 123, 123, 221, 227, 195,
		94, 223, 246, 252, 194, 252, 55, 100, 64, 183, 115, 181, 189, 139,
		224, 129, 254, 22, 4, 248, 32, 116, 187, 114, 189, 198, 216, 55, 209,
		214, 41, 92, 109, 225, 107, 134, 86, 195, 46, 23, 119, 187, 166, 171,
		70, 221, 53, 63, 171, 105, 151, 107, 187, 93, 221, 85, 235, 119, 32,
		190, 5, 243, 61, 232, 221, 181, 90, 175, 217, 122, 237, 130, 105, 97,
		44, 91, 98, 153, 9, 203, 60, 251, 133, 112, 181, 132, 175, 21, 122,
		45, 216, 92, 194, 238, 138, 174, 154, 116, 215, 250, 188, 22, 114,
		46, 145, 119, 221, 59, 48, 222, 130, 243, 30, 220, 117, 215, 157,
		215, 160, 77, 87, 112, 53, 134, 175, 25, 156, 235, 224, 93, 206, 85,
		171, 238, 218, 115, 185, 210, 173, 102, 231, 53, 90, 175, 193, 152,
		235, 197, 93, 170, 38, 28, 248, 90, 169, 11, 249, 189, 118, 106, 67,
		123, 175, 213, 240, 208, 212, 136, 202, 230, 74, 117, 226, 178, 187,
		140, 205, 133, 106, 197, 99, 119, 201, 152, 43, 198, 93, 214, 91, 84,
		30, 99, 245, 26, 151, 231, 216, 188, 71, 230, 65, 58, 47, 210, 184,
		113, 201, 149, 59, 238, 28, 114, 37, 67, 61, 233, 105, 194, 79, 83,
		98, 186, 16, 212, 149, 154, 54, 28, 181, 101, 166, 17, 73, 125, 201,
		233, 68, 81, 99, 110, 90, 17, 226, 108, 20, 103, 155, 120, 219, 197,
		219, 34, 238, 86, 113, 55, 137, 103, 90, 60, 243, 209, 154, 179, 238,
		146, 180, 230, 162, 53, 229, 155, 185, 106, 205, 207, 126, 161, 87,
		147, 185, 92, 86, 63, 163, 58, 90, 214, 201, 174, 110, 246, 234, 73,
		86, 19, 182, 154, 178, 209, 133, 174, 174, 172, 180, 97, 172, 45, 29,
		141, 40, 235, 203, 75, 39, 194, 26, 211, 210, 138, 38, 230, 154, 113,
		151, 126, 51, 5, 173, 6, 105, 205, 72, 107, 14, 154, 139, 209, 154,
		132, 238, 162, 180, 102, 162, 215, 210, 171, 121, 104, 46, 68, 119,
		233, 89, 109, 207, 92, 124, 238, 10, 244, 218, 159, 185, 0, 221, 117,
		107, 46, 92, 119, 117, 186, 176, 169, 99, 75, 45, 131, 42, 153, 83,
		205, 204, 60, 119, 102, 201, 128, 115, 9, 188, 75, 223, 92, 251, 238,
		162, 55, 87, 189, 187, 254, 182, 233, 183, 77, 226, 112, 66, 141,
		211, 110, 157, 121, 243, 20, 155, 103, 221, 58, 243, 230, 121, 55,
		206, 189, 113, 210, 141, 19, 111, 158, 40, 159, 59, 185, 164, 202,
		63, 83, 14, 122, 244, 57, 163, 75, 38, 253, 19, 233, 160, 25, 230,
		186, 48, 87, 133, 185, 38, 204, 165, 97, 46, 12, 115, 89, 152, 139,
		194, 92, 154, 228, 218, 48, 23, 38, 185, 136, 27, 202, 97, 174, 226,
		134, 242, 58, 238, 215, 114, 189, 158, 243, 181, 228, 121, 23, 161,
		199, 168, 222, 198, 232, 57, 78, 239, 81, 122, 144, 212, 139, 4, 156,
		103, 224, 60, 11, 231, 73, 56, 207, 193, 121, 10, 206, 115, 199, 162,
		62, 30, 61, 48, 169, 130, 75, 195, 203, 37, 222, 46, 225, 113, 5,
		175, 11, 188, 106, 227, 93, 187, 223, 153, 112, 77, 135, 123, 90, 54,
		79, 179, 121, 146, 205, 115, 108, 158, 223, 94, 235, 54, 151, 183,
		187, 74, 56, 7, 66, 174, 115, 175, 149, 155, 203, 220, 93, 15, 68,
		109, 97, 106, 252, 80, 21, 136, 154, 191, 84, 244, 161, 158, 88, 141,
		197, 107, 40, 230, 90, 113, 151, 138, 185, 82, 220, 101, 94, 209,
		245, 142, 154, 87, 117, 189, 170, 231, 85, 85, 239, 42, 141, 213,
		114, 188, 86, 99, 46, 28, 119, 221, 152, 203, 198, 93, 186, 238, 10,
		229, 34, 40, 27, 121, 188, 216, 227, 198, 241, 177, 138, 175, 21,
		193, 172, 9, 110, 45, 177, 154, 142, 215, 212, 205, 70, 100, 215, 34,
		191, 26, 217, 245, 200, 175, 63, 117, 245, 233, 107, 82, 93, 145,
		250, 42, 205, 51, 104, 162, 201, 243, 12, 158, 104, 184, 60, 179, 37,
		218, 46, 201, 114, 105, 230, 205, 179, 210, 133, 114, 19, 45, 156,
		100, 166, 131, 253, 166, 25, 65, 207, 4, 138, 118, 80, 178, 130, 154,
		117, 244, 108, 163, 104, 32, 37, 243, 168, 89, 180, 93, 165, 253, 58,
		109, 87, 106, 191, 110, 221, 85, 235, 175, 101, 119, 37, 251, 107,
		53, 207, 166, 137, 86, 207, 179, 121, 162, 253, 242, 172, 151, 104,
		194, 36, 3, 166, 89, 57, 207, 78, 23, 58, 78, 52, 116, 146, 161, 14,
		214, 156, 102, 11, 61, 75, 40, 154, 67, 201, 24, 106, 70, 210, 51,
		145, 162, 157, 148, 172, 164, 102, 117, 238, 162, 115, 23, 54, 207,
		172, 137, 134, 207, 51, 123, 162, 25, 243, 140, 152, 104, 201, 36,
		59, 166, 25, 59, 207, 212, 137, 246, 78, 178, 118, 154, 73, 244, 12,
		162, 104, 21, 37, 155, 168, 217, 74, 207, 82, 138, 230, 82, 50, 150,
		154, 69, 120, 78, 194, 146, 65, 141, 45, 106, 108, 215, 99, 195, 30,
		11, 84, 89, 162, 202, 114, 93, 22, 236, 178, 67, 141, 61, 106, 236,
		215, 99, 199, 30, 43, 84, 89, 163, 202, 122, 93, 86, 236, 178, 159,
		156, 245, 36, 45, 203, 103, 87, 78, 235, 114, 178, 150, 155, 45, 125,
		86, 233, 180, 77, 39, 99, 186, 153, 86, 213, 66, 204, 245, 97, 174,
		14, 115, 137, 152, 11, 196, 92, 30, 230, 146, 123, 237, 220, 107,
		105, 103, 91, 59, 91, 217, 217, 206, 206, 150, 19, 183, 152, 184,
		141, 196, 109, 37, 110, 85, 113, 187, 137, 91, 72, 220, 82, 226, 214,
		20, 183, 154, 184, 253, 196, 109, 38, 110, 39, 113, 123, 137, 91, 73,
		220, 90, 226, 22, 4, 184, 55, 192, 181, 1, 46, 13, 112, 151, 128,
		155, 165, 92, 44, 229, 134, 40, 23, 5, 184, 54, 203, 117, 88, 110,
		206, 114, 103, 44, 25, 99, 73, 220, 113, 229, 174, 11, 198, 115, 47,
		150, 44, 155, 110, 222, 116, 197, 166, 59, 54, 221, 188, 233, 246,
		124, 215, 231, 99, 59, 79, 229, 121, 25, 208, 121, 131, 78, 246, 115,
		51, 235, 246, 254, 216, 87, 200, 191, 64, 126, 11, 50, 28, 43, 223,
		192, 10, 44, 214, 224, 81, 10, 151, 114, 56, 172, 196, 99, 45, 38,
		165, 177, 41, 143, 141, 136, 28, 96, 55, 1, 103, 190, 215, 237, 191,
		153, 94, 78, 78, 171, 242, 151, 149, 193, 188, 156, 118, 46, 181,
		119, 53, 156, 203, 225, 93, 83, 221, 165, 234, 88, 84, 83, 165, 90,
		102, 85, 222, 171, 146, 85, 213, 12, 111, 186, 101, 5, 62, 107, 48,
		42, 133, 85, 57, 108, 86, 98, 180, 22, 167, 210, 120, 149, 199, 139,
		143, 3, 48, 219, 128, 219, 220, 203, 70, 224, 54, 72, 174, 189, 118,
		109, 237, 92, 108, 239, 98, 47, 51, 201, 207, 70, 142, 102, 114, 178,
		146, 155, 241, 181, 185, 175, 103, 122, 69, 221, 43, 218, 95, 121, 1,
		75, 230, 87, 51, 89, 158, 197, 18, 141, 150, 100, 179, 52, 179, 249,
		238, 205, 199, 104, 158, 90, 243, 178, 156, 243, 234, 156, 12, 231,
		102, 53, 117, 182, 233, 243, 76, 157, 105, 10, 141, 211, 232, 156,
		74, 223, 116, 26, 220, 107, 219, 230, 226, 118, 23, 186, 215, 198,
		205, 69, 238, 46, 178, 233, 154, 77, 215, 113, 158, 134, 243, 108,
		156, 39, 227, 60, 15, 231, 41, 57, 207, 200, 121, 66, 206, 243, 113,
		158, 139, 243, 84, 156, 103, 226, 60, 17, 231, 153, 61, 106, 238, 85,
		95, 207, 58, 171, 93, 88, 237, 82, 244, 181, 192, 240, 18, 128, 157,
		0, 236, 4, 96, 39, 0, 251, 68, 216, 39, 194, 62, 17, 246, 137, 176,
		15, 144, 125, 128, 236, 3, 100, 31, 32, 27, 98, 217, 16, 203, 134,
		88, 54, 196, 178, 63, 128, 253, 1, 236, 15, 96, 127, 0, 187, 102,
		216, 82, 195, 150, 26, 182, 212, 176, 165, 134, 141, 51, 108, 214,
		99, 179, 30, 155, 245, 216, 172, 199, 126, 130, 246, 19, 180, 159,
		160, 253, 4, 237, 48, 108, 135, 129, 59, 12, 221, 26, 243, 254, 195,
		119, 124, 192, 227, 3, 238, 249, 240, 207, 135, 115, 62, 28, 1, 217,
		16, 200, 238, 124, 184, 87, 196, 189, 34, 158, 0, 236, 19, 97, 31,
		32, 27, 98, 217, 31, 192, 150, 26, 54, 235, 177, 159, 160, 157, 0,
		236, 19, 97, 31, 32, 27, 98, 217, 31, 192, 150, 26, 54, 235, 177,
		159, 160, 157, 0, 236, 19, 97, 31, 32, 27, 98, 217, 31, 192, 150, 26,
		54, 235, 177, 159, 160, 13, 11, 109, 88, 104, 159, 106, 124, 65, 225,
		11, 10, 31, 21, 57, 169, 200, 107, 134, 141, 51, 108, 175, 96, 3, 12,
		59, 96, 216, 234, 202, 110, 87, 54, 205, 176, 111, 134, 77, 51, 236,
		134, 97, 3, 12, 59, 96, 216, 234, 202, 110, 87, 54, 205, 176, 111,
		134, 77, 51, 236, 134, 97, 3, 12, 59, 96, 216, 234, 202, 110, 87, 54,
		205, 176, 111, 134, 77, 51, 236, 134, 97, 3, 12, 59, 96, 216, 234,
		202, 110, 87, 54, 205, 176, 111, 134, 77, 51, 236, 134, 97, 3, 12,
		59, 96, 216, 234, 202, 110, 87, 54, 205, 176, 111, 134, 77, 51, 236,
		134, 97, 3, 12, 59, 96, 216, 234, 202, 110, 87, 54, 205, 176, 111,
		134, 77, 51, 236, 134, 97, 191, 2, 188, 45, 225, 175, 0, 151, 75,
		120, 92, 194, 41, 55, 238, 157, 113, 88, 104, 195, 66, 219, 68, 217,
		36, 194, 230, 208, 184, 87, 198, 183, 49, 222, 149, 113, 88, 104,
		195, 66, 219, 68, 217, 36, 194, 230, 208, 184, 87, 198, 183, 49, 222,
		149, 113, 250, 132, 175, 35, 156, 116, 229, 234, 8, 31, 93, 121, 125,
		194, 7, 16, 94, 128, 240, 19, 132, 151, 32, 28, 44, 216, 218, 192, 6,
		11, 182, 54, 176, 193, 69, 30, 46, 114, 212, 154, 163, 246, 9, 181,
		231, 168, 125, 2, 96, 106, 251, 80, 3, 152, 234, 62, 212, 8, 162,
		194, 48, 117, 126, 168, 12, 68, 221, 95, 170, 250, 80, 37, 136, 26,
		195, 84, 250, 161, 54, 16, 149, 127, 169, 235, 67, 229, 34, 217, 17,
		199, 60, 136, 190, 193, 201, 2, 78, 102, 209, 235, 143, 233, 85, 76,
		55, 124, 122, 226, 211, 193, 151, 238, 61, 245, 242, 165, 127, 144,
		18, 129, 148, 3, 92, 215, 160, 42, 1, 85, 43, 200, 229, 196, 185, 32,
		206, 77, 144, 203, 135, 115, 22, 228, 122, 226, 156, 16, 231, 40,
		200, 245, 195, 185, 14, 106, 114, 144, 221, 128, 236, 7, 212, 180,
		251, 46, 221, 83, 243, 206, 187, 186, 230, 212, 161, 186, 142, 23,
		183, 205, 182, 69, 221, 45, 47, 13, 219, 169, 200, 123, 194, 50, 40,
		154, 97, 112, 236, 133, 238, 105, 116, 103, 98, 153, 223, 155, 249,
		142, 26, 120, 94, 193, 54, 231, 21, 181, 176, 188, 147, 108, 142, 36,
		170, 37, 121, 227, 218, 252, 86, 84, 186, 242, 170, 113, 119, 142,
		99, 95, 220, 149, 225, 238, 16, 199, 250, 151, 186, 198, 93, 58, 142,
		129, 113, 119, 134, 187, 68, 28, 243, 95, 42, 30, 199, 244, 152, 70,
		200, 48, 63, 138, 153, 177, 12, 141, 101, 114, 28, 179, 99, 154, 32,
		195, 248, 40, 38, 198, 50, 50, 150, 185, 246, 215, 181, 191, 164,
		125, 31, 45, 124, 105, 227, 77, 43, 15, 65, 84, 23, 166, 202, 15,
		117, 129, 168, 250, 75, 77, 31, 170, 14, 231, 237, 71, 47, 192, 249,
		247, 209, 59, 144, 158, 133, 243, 240, 163, 79, 32, 61, 254, 230,
		207, 71, 143, 195, 249, 250, 209, 255, 111, 158, 125, 244, 109, 116,
		119, 99, 59, 32, 211, 115, 232, 190, 195, 246, 43, 166, 179, 177,
		221, 144, 99, 137, 44, 187, 97, 59, 35, 189, 222, 184, 11, 199, 93,
		30, 238, 246, 112, 247, 145, 187, 142, 220, 117, 237, 175, 107, 127,
		173, 200, 107, 67, 247, 169, 163, 86, 189, 25, 235, 188, 74, 77, 101,
		234, 238, 83, 121, 95, 158, 10, 243, 84, 153, 215, 59, 61, 245, 233,
		169, 81, 175, 87, 230, 89, 43, 207, 150, 73, 230, 74, 50, 50, 171,
		149, 121, 77, 204, 106, 99, 94, 59, 30, 29, 242, 232, 128, 23, 87, 4,
		123, 34, 216, 15, 225, 190, 8, 246, 68, 176, 143, 102, 115, 60, 155,
		107, 137, 122, 203, 102, 93, 242, 110, 19, 181, 155, 205, 224, 228,
		13, 40, 234, 64, 155, 13, 202, 171, 81, 84, 142, 54, 127, 148, 151,
		154, 205, 244, 108, 230, 37, 170, 47, 155, 131, 201, 43, 78, 84, 114,
		54, 159, 147, 23, 161, 168, 10, 109, 110, 40, 111, 72, 81, 71, 218,
		108, 82, 222, 107, 54, 223, 179, 121, 152, 168, 197, 108, 70, 38,
		111, 58, 81, 215, 217, 236, 78, 222, 135, 162, 70, 180, 153, 162,
		188, 40, 69, 85, 105, 115, 75, 121, 255, 121, 246, 202, 51, 128, 146,
		193, 146, 76, 243, 248, 240, 194, 39, 157, 222, 232, 244, 222, 156,
		239, 230, 252, 54, 231, 175, 57, 159, 205, 249, 113, 206, 135, 115,
		190, 154, 243, 209, 156, 159, 230, 252, 246, 50, 181, 151, 105, 216,
		249, 195, 206, 151, 115, 254, 156, 243, 153, 125, 244, 236, 163, 102,
		31, 57, 251, 168, 192, 71, 16, 62, 50, 240, 209, 130, 143, 24, 124,
		244, 224, 163, 6, 31, 57, 248, 72, 5, 71, 51, 56, 114, 193, 81, 229,
		142, 88, 112, 84, 131, 163, 175, 29, 181, 224, 104, 5, 71, 207, 41,
		250, 89, 209, 78, 1, 116, 10, 208, 211, 35, 158, 30, 49, 251, 136,
		217, 71, 207, 62, 122, 246, 81, 179, 143, 154, 125, 228, 236, 35,
		103, 31, 101, 251, 40, 219, 71, 226, 62, 18, 247, 145, 182, 143, 180,
		125, 20, 238, 163, 112, 31, 85, 251, 168, 218, 71, 216, 62, 194, 246,
		145, 181, 143, 172, 125, 116, 237, 163, 107, 31, 41, 249, 8, 201, 71,
		73, 62, 170, 242, 145, 149, 143, 152, 124, 4, 229, 35, 39, 31, 61,
		249, 72, 202, 71, 83, 62, 138, 242, 17, 150, 143, 186, 124, 164, 229,
		163, 20, 28, 113, 231, 168, 59, 71, 0, 0, 0
	}
};
/* DZ_TABLES_END */

#ifdef __cplusplus
extern "C" {
#endif

DZ_API DZ__FN dz_u32 dz_version(void)
{
	return DZ_VERSION;
}

#ifdef __cplusplus
}
#endif

#endif /* DIZAM_IMPL_ONCE */
#endif /* DZ_IMPLEMENTATION */
