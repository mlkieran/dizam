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
