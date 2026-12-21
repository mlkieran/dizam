/*
 * dizam.h - x86 / x86-64 instruction decoder and encoder, single header.
 *
 * STATUS: partial.  Implemented and tested: dz_len, dz_decode, dz_version,
 * the operand constructors and the dz_enc / dz_emit macros.  Declared but not
 * yet defined: dz_ops, dz_detail, dz_target, dz_mods, the formatter, the
 * encoder, the emitter and the relocation helpers.  See README.md for the
 * contract and PLAN.md for the build order.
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

/* mnemonics: the ids of the row table (tools/overlay/names.dzo); 1985 names */
#define DZ_MN_INVALID 0x000
#define DZ_MN_AAA 0x001
#define DZ_MN_AAD 0x002
#define DZ_MN_AADD 0x003
#define DZ_MN_AAM 0x004
#define DZ_MN_AAND 0x005
#define DZ_MN_AAS 0x006
#define DZ_MN_ADC 0x007
#define DZ_MN_ADCX 0x008
#define DZ_MN_ADD 0x009
#define DZ_MN_ADDPD 0x00a
#define DZ_MN_ADDPS 0x00b
#define DZ_MN_ADDSD 0x00c
#define DZ_MN_ADDSS 0x00d
#define DZ_MN_ADDSUBPD 0x00e
#define DZ_MN_ADDSUBPS 0x00f
#define DZ_MN_ADOX 0x010
#define DZ_MN_AESDEC 0x011
#define DZ_MN_AESDEC128KL 0x012
#define DZ_MN_AESDEC256KL 0x013
#define DZ_MN_AESDECLAST 0x014
#define DZ_MN_AESDECWIDE128KL 0x015
#define DZ_MN_AESDECWIDE256KL 0x016
#define DZ_MN_AESENC 0x017
#define DZ_MN_AESENC128KL 0x018
#define DZ_MN_AESENC256KL 0x019
#define DZ_MN_AESENCLAST 0x01a
#define DZ_MN_AESENCWIDE128KL 0x01b
#define DZ_MN_AESENCWIDE256KL 0x01c
#define DZ_MN_AESIMC 0x01d
#define DZ_MN_AESKEYGENASSIST 0x01e
#define DZ_MN_AND 0x01f
#define DZ_MN_ANDN 0x020
#define DZ_MN_ANDNPD 0x021
#define DZ_MN_ANDNPS 0x022
#define DZ_MN_ANDPD 0x023
#define DZ_MN_ANDPS 0x024
#define DZ_MN_AOR 0x025
#define DZ_MN_ARPL 0x026
#define DZ_MN_AXOR 0x027
#define DZ_MN_BEXTR 0x028
#define DZ_MN_BEXTR_XOP 0x029
#define DZ_MN_BLCFILL 0x02a
#define DZ_MN_BLCI 0x02b
#define DZ_MN_BLCIC 0x02c
#define DZ_MN_BLCMSK 0x02d
#define DZ_MN_BLCS 0x02e
#define DZ_MN_BLENDPD 0x02f
#define DZ_MN_BLENDPS 0x030
#define DZ_MN_BLENDVPD 0x031
#define DZ_MN_BLENDVPS 0x032
#define DZ_MN_BLSFILL 0x033
#define DZ_MN_BLSI 0x034
#define DZ_MN_BLSIC 0x035
#define DZ_MN_BLSMSK 0x036
#define DZ_MN_BLSR 0x037
#define DZ_MN_BNDCL 0x038
#define DZ_MN_BNDCN 0x039
#define DZ_MN_BNDCU 0x03a
#define DZ_MN_BNDLDX 0x03b
#define DZ_MN_BNDMK 0x03c
#define DZ_MN_BNDMOV 0x03d
#define DZ_MN_BNDSTX 0x03e
#define DZ_MN_BOUND 0x03f
#define DZ_MN_BSF 0x040
#define DZ_MN_BSR 0x041
#define DZ_MN_BSRINIT 0x042
#define DZ_MN_BSRMOVF 0x043
#define DZ_MN_BSRMOVH 0x044
#define DZ_MN_BSRMOVL 0x045
#define DZ_MN_BSWAP 0x046
#define DZ_MN_BT 0x047
#define DZ_MN_BTC 0x048
#define DZ_MN_BTR 0x049
#define DZ_MN_BTS 0x04a
#define DZ_MN_BZHI 0x04b
#define DZ_MN_CALL 0x04c
#define DZ_MN_CALL_FAR 0x04d
#define DZ_MN_CBW 0x04e
#define DZ_MN_CCMPO 0x04f
#define DZ_MN_CCMPNO 0x050
#define DZ_MN_CCMPB 0x051
#define DZ_MN_CCMPNB 0x052
#define DZ_MN_CCMPZ 0x053
#define DZ_MN_CCMPNZ 0x054
#define DZ_MN_CCMPBE 0x055
#define DZ_MN_CCMPNBE 0x056
#define DZ_MN_CCMPS 0x057
#define DZ_MN_CCMPNS 0x058
#define DZ_MN_CCMPT 0x059
#define DZ_MN_CCMPF 0x05a
#define DZ_MN_CCMPL 0x05b
#define DZ_MN_CCMPNL 0x05c
#define DZ_MN_CCMPLE 0x05d
#define DZ_MN_CCMPNLE 0x05e
#define DZ_MN_CDQ 0x05f
#define DZ_MN_CDQE 0x060
#define DZ_MN_CFCMOVO 0x061
#define DZ_MN_CFCMOVNO 0x062
#define DZ_MN_CFCMOVB 0x063
#define DZ_MN_CFCMOVNB 0x064
#define DZ_MN_CFCMOVZ 0x065
#define DZ_MN_CFCMOVNZ 0x066
#define DZ_MN_CFCMOVBE 0x067
#define DZ_MN_CFCMOVNBE 0x068
#define DZ_MN_CFCMOVS 0x069
#define DZ_MN_CFCMOVNS 0x06a
#define DZ_MN_CFCMOVP 0x06b
#define DZ_MN_CFCMOVNP 0x06c
#define DZ_MN_CFCMOVL 0x06d
#define DZ_MN_CFCMOVNL 0x06e
#define DZ_MN_CFCMOVLE 0x06f
#define DZ_MN_CFCMOVNLE 0x070
#define DZ_MN_CLAC 0x071
#define DZ_MN_CLC 0x072
#define DZ_MN_CLD 0x073
#define DZ_MN_CLDEMOTE 0x074
#define DZ_MN_CLFLUSH 0x075
#define DZ_MN_CLFLUSHOPT 0x076
#define DZ_MN_CLGI 0x077
#define DZ_MN_CLI 0x078
#define DZ_MN_CLRSSBSY 0x079
#define DZ_MN_CLTS 0x07a
#define DZ_MN_CLUI 0x07b
#define DZ_MN_CLWB 0x07c
#define DZ_MN_CLZERO 0x07d
#define DZ_MN_CMC 0x07e
#define DZ_MN_CMOVO 0x07f
#define DZ_MN_CMOVNO 0x080
#define DZ_MN_CMOVB 0x081
#define DZ_MN_CMOVNB 0x082
#define DZ_MN_CMOVZ 0x083
#define DZ_MN_CMOVNZ 0x084
#define DZ_MN_CMOVBE 0x085
#define DZ_MN_CMOVNBE 0x086
#define DZ_MN_CMOVS 0x087
#define DZ_MN_CMOVNS 0x088
#define DZ_MN_CMOVP 0x089
#define DZ_MN_CMOVNP 0x08a
#define DZ_MN_CMOVL 0x08b
#define DZ_MN_CMOVNL 0x08c
#define DZ_MN_CMOVLE 0x08d
#define DZ_MN_CMOVNLE 0x08e
#define DZ_MN_CMP 0x08f
#define DZ_MN_CMPBEXADD 0x090
#define DZ_MN_CMPBXADD 0x091
#define DZ_MN_CMPLEXADD 0x092
#define DZ_MN_CMPLXADD 0x093
#define DZ_MN_CMPNBEXADD 0x094
#define DZ_MN_CMPNBXADD 0x095
#define DZ_MN_CMPNLEXADD 0x096
#define DZ_MN_CMPNLXADD 0x097
#define DZ_MN_CMPNOXADD 0x098
#define DZ_MN_CMPNPXADD 0x099
#define DZ_MN_CMPNSXADD 0x09a
#define DZ_MN_CMPNZXADD 0x09b
#define DZ_MN_CMPOXADD 0x09c
#define DZ_MN_CMPPD 0x09d
#define DZ_MN_CMPPS 0x09e
#define DZ_MN_CMPPXADD 0x09f
#define DZ_MN_CMPSB 0x0a0
#define DZ_MN_CMPSD 0x0a1
#define DZ_MN_CMPSD_XMM 0x0a2
#define DZ_MN_CMPSQ 0x0a3
#define DZ_MN_CMPSS 0x0a4
#define DZ_MN_CMPSW 0x0a5
#define DZ_MN_CMPSXADD 0x0a6
#define DZ_MN_CMPXCHG 0x0a7
#define DZ_MN_CMPXCHG16B 0x0a8
#define DZ_MN_CMPXCHG8B 0x0a9
#define DZ_MN_CMPZXADD 0x0aa
#define DZ_MN_COMISD 0x0ab
#define DZ_MN_COMISS 0x0ac
#define DZ_MN_CPUID 0x0ad
#define DZ_MN_CQO 0x0ae
#define DZ_MN_CRC32 0x0af
#define DZ_MN_CTESTO 0x0b0
#define DZ_MN_CTESTNO 0x0b1
#define DZ_MN_CTESTB 0x0b2
#define DZ_MN_CTESTNB 0x0b3
#define DZ_MN_CTESTZ 0x0b4
#define DZ_MN_CTESTNZ 0x0b5
#define DZ_MN_CTESTBE 0x0b6
#define DZ_MN_CTESTNBE 0x0b7
#define DZ_MN_CTESTS 0x0b8
#define DZ_MN_CTESTNS 0x0b9
#define DZ_MN_CTESTT 0x0ba
#define DZ_MN_CTESTF 0x0bb
#define DZ_MN_CTESTL 0x0bc
#define DZ_MN_CTESTNL 0x0bd
#define DZ_MN_CTESTLE 0x0be
#define DZ_MN_CTESTNLE 0x0bf
#define DZ_MN_CVTDQ2PD 0x0c0
#define DZ_MN_CVTDQ2PS 0x0c1
#define DZ_MN_CVTPD2DQ 0x0c2
#define DZ_MN_CVTPD2PI 0x0c3
#define DZ_MN_CVTPD2PS 0x0c4
#define DZ_MN_CVTPI2PD 0x0c5
#define DZ_MN_CVTPI2PS 0x0c6
#define DZ_MN_CVTPS2DQ 0x0c7
#define DZ_MN_CVTPS2PD 0x0c8
#define DZ_MN_CVTPS2PI 0x0c9
#define DZ_MN_CVTSD2SI 0x0ca
#define DZ_MN_CVTSD2SS 0x0cb
#define DZ_MN_CVTSI2SD 0x0cc
#define DZ_MN_CVTSI2SS 0x0cd
#define DZ_MN_CVTSS2SD 0x0ce
#define DZ_MN_CVTSS2SI 0x0cf
#define DZ_MN_CVTTPD2DQ 0x0d0
#define DZ_MN_CVTTPD2PI 0x0d1
#define DZ_MN_CVTTPS2DQ 0x0d2
#define DZ_MN_CVTTPS2PI 0x0d3
#define DZ_MN_CVTTSD2SI 0x0d4
#define DZ_MN_CVTTSS2SI 0x0d5
#define DZ_MN_CWD 0x0d6
#define DZ_MN_CWDE 0x0d7
#define DZ_MN_DAA 0x0d8
#define DZ_MN_DAS 0x0d9
#define DZ_MN_DEC 0x0da
#define DZ_MN_DIV 0x0db
#define DZ_MN_DIVPD 0x0dc
#define DZ_MN_DIVPS 0x0dd
#define DZ_MN_DIVSD 0x0de
#define DZ_MN_DIVSS 0x0df
#define DZ_MN_DPPD 0x0e0
#define DZ_MN_DPPS 0x0e1
#define DZ_MN_EMMS 0x0e2
#define DZ_MN_ENCLS 0x0e3
#define DZ_MN_ENCLU 0x0e4
#define DZ_MN_ENCLV 0x0e5
#define DZ_MN_ENCODEKEY128 0x0e6
#define DZ_MN_ENCODEKEY256 0x0e7
#define DZ_MN_ENDBR32 0x0e8
#define DZ_MN_ENDBR64 0x0e9
#define DZ_MN_ENQCMD 0x0ea
#define DZ_MN_ENQCMDS 0x0eb
#define DZ_MN_ENTER 0x0ec
#define DZ_MN_ERETS 0x0ed
#define DZ_MN_ERETU 0x0ee
#define DZ_MN_EXTRACTPS 0x0ef
#define DZ_MN_EXTRQ 0x0f0
#define DZ_MN_F2XM1 0x0f1
#define DZ_MN_FABS 0x0f2
#define DZ_MN_FADD 0x0f3
#define DZ_MN_FADDP 0x0f4
#define DZ_MN_FBLD 0x0f5
#define DZ_MN_FBSTP 0x0f6
#define DZ_MN_FCHS 0x0f7
#define DZ_MN_FCMOVB 0x0f8
#define DZ_MN_FCMOVBE 0x0f9
#define DZ_MN_FCMOVE 0x0fa
#define DZ_MN_FCMOVNB 0x0fb
#define DZ_MN_FCMOVNBE 0x0fc
#define DZ_MN_FCMOVNE 0x0fd
#define DZ_MN_FCMOVNU 0x0fe
#define DZ_MN_FCMOVU 0x0ff
#define DZ_MN_FCOM 0x100
#define DZ_MN_FCOMI 0x101
#define DZ_MN_FCOMIP 0x102
#define DZ_MN_FCOMP 0x103
#define DZ_MN_FCOMPP 0x104
#define DZ_MN_FCOS 0x105
#define DZ_MN_FDECSTP 0x106
#define DZ_MN_FDISI8087_NOP 0x107
#define DZ_MN_FDIV 0x108
#define DZ_MN_FDIVP 0x109
#define DZ_MN_FDIVR 0x10a
#define DZ_MN_FDIVRP 0x10b
#define DZ_MN_FEMMS 0x10c
#define DZ_MN_FENI8087_NOP 0x10d
#define DZ_MN_FFREE 0x10e
#define DZ_MN_FFREEP 0x10f
#define DZ_MN_FIADD 0x110
#define DZ_MN_FICOM 0x111
#define DZ_MN_FICOMP 0x112
#define DZ_MN_FIDIV 0x113
#define DZ_MN_FIDIVR 0x114
#define DZ_MN_FILD 0x115
#define DZ_MN_FIMUL 0x116
#define DZ_MN_FINCSTP 0x117
#define DZ_MN_FIST 0x118
#define DZ_MN_FISTP 0x119
#define DZ_MN_FISTTP 0x11a
#define DZ_MN_FISUB 0x11b
#define DZ_MN_FISUBR 0x11c
#define DZ_MN_FLD 0x11d
#define DZ_MN_FLD1 0x11e
#define DZ_MN_FLDCW 0x11f
#define DZ_MN_FLDENV 0x120
#define DZ_MN_FLDL2E 0x121
#define DZ_MN_FLDL2T 0x122
#define DZ_MN_FLDLG2 0x123
#define DZ_MN_FLDLN2 0x124
#define DZ_MN_FLDPI 0x125
#define DZ_MN_FLDZ 0x126
#define DZ_MN_FMUL 0x127
#define DZ_MN_FMULP 0x128
#define DZ_MN_FNCLEX 0x129
#define DZ_MN_FNINIT 0x12a
#define DZ_MN_FNOP 0x12b
#define DZ_MN_FNSAVE 0x12c
#define DZ_MN_FNSTCW 0x12d
#define DZ_MN_FNSTENV 0x12e
#define DZ_MN_FNSTSW 0x12f
#define DZ_MN_FPATAN 0x130
#define DZ_MN_FPREM 0x131
#define DZ_MN_FPREM1 0x132
#define DZ_MN_FPTAN 0x133
#define DZ_MN_FRNDINT 0x134
#define DZ_MN_FRSTOR 0x135
#define DZ_MN_FSCALE 0x136
#define DZ_MN_FSETPM287_NOP 0x137
#define DZ_MN_FSIN 0x138
#define DZ_MN_FSINCOS 0x139
#define DZ_MN_FSQRT 0x13a
#define DZ_MN_FST 0x13b
#define DZ_MN_FSTP 0x13c
#define DZ_MN_FSTPNCE 0x13d
#define DZ_MN_FSUB 0x13e
#define DZ_MN_FSUBP 0x13f
#define DZ_MN_FSUBR 0x140
#define DZ_MN_FSUBRP 0x141
#define DZ_MN_FTST 0x142
#define DZ_MN_FUCOM 0x143
#define DZ_MN_FUCOMI 0x144
#define DZ_MN_FUCOMIP 0x145
#define DZ_MN_FUCOMP 0x146
#define DZ_MN_FUCOMPP 0x147
#define DZ_MN_FWAIT 0x148
#define DZ_MN_FXAM 0x149
#define DZ_MN_FXCH 0x14a
#define DZ_MN_FXRSTOR 0x14b
#define DZ_MN_FXRSTOR64 0x14c
#define DZ_MN_FXSAVE 0x14d
#define DZ_MN_FXSAVE64 0x14e
#define DZ_MN_FXTRACT 0x14f
#define DZ_MN_FYL2X 0x150
#define DZ_MN_FYL2XP1 0x151
#define DZ_MN_GETSEC 0x152
#define DZ_MN_GF2P8AFFINEINVQB 0x153
#define DZ_MN_GF2P8AFFINEQB 0x154
#define DZ_MN_GF2P8MULB 0x155
#define DZ_MN_HADDPD 0x156
#define DZ_MN_HADDPS 0x157
#define DZ_MN_HLT 0x158
#define DZ_MN_HRESET 0x159
#define DZ_MN_HSUBPD 0x15a
#define DZ_MN_HSUBPS 0x15b
#define DZ_MN_IBHF 0x15c
#define DZ_MN_IDIV 0x15d
#define DZ_MN_IMUL 0x15e
#define DZ_MN_IN 0x15f
#define DZ_MN_INC 0x160
#define DZ_MN_INCSSPD 0x161
#define DZ_MN_INCSSPQ 0x162
#define DZ_MN_INSB 0x163
#define DZ_MN_INSD 0x164
#define DZ_MN_INSERTPS 0x165
#define DZ_MN_INSERTQ 0x166
#define DZ_MN_INSW 0x167
#define DZ_MN_INT 0x168
#define DZ_MN_INT1 0x169
#define DZ_MN_INT3 0x16a
#define DZ_MN_INTO 0x16b
#define DZ_MN_INVD 0x16c
#define DZ_MN_INVEPT 0x16d
#define DZ_MN_INVLPG 0x16e
#define DZ_MN_INVLPGA 0x16f
#define DZ_MN_INVLPGB 0x170
#define DZ_MN_INVPCID 0x171
#define DZ_MN_INVVPID 0x172
#define DZ_MN_IRET 0x173
#define DZ_MN_IRETD 0x174
#define DZ_MN_IRETQ 0x175
#define DZ_MN_JCXZ 0x176
#define DZ_MN_JECXZ 0x177
#define DZ_MN_JMP 0x178
#define DZ_MN_JMPABS 0x179
#define DZ_MN_JMP_FAR 0x17a
#define DZ_MN_JO 0x17b
#define DZ_MN_JNO 0x17c
#define DZ_MN_JB 0x17d
#define DZ_MN_JNB 0x17e
#define DZ_MN_JZ 0x17f
#define DZ_MN_JNZ 0x180
#define DZ_MN_JBE 0x181
#define DZ_MN_JNBE 0x182
#define DZ_MN_JS 0x183
#define DZ_MN_JNS 0x184
#define DZ_MN_JP 0x185
#define DZ_MN_JNP 0x186
#define DZ_MN_JL 0x187
#define DZ_MN_JNL 0x188
#define DZ_MN_JLE 0x189
#define DZ_MN_JNLE 0x18a
#define DZ_MN_JRCXZ 0x18b
#define DZ_MN_KADDB 0x18c
#define DZ_MN_KADDD 0x18d
#define DZ_MN_KADDQ 0x18e
#define DZ_MN_KADDW 0x18f
#define DZ_MN_KANDB 0x190
#define DZ_MN_KANDD 0x191
#define DZ_MN_KANDNB 0x192
#define DZ_MN_KANDND 0x193
#define DZ_MN_KANDNQ 0x194
#define DZ_MN_KANDNW 0x195
#define DZ_MN_KANDQ 0x196
#define DZ_MN_KANDW 0x197
#define DZ_MN_KMOVB 0x198
#define DZ_MN_KMOVD 0x199
#define DZ_MN_KMOVQ 0x19a
#define DZ_MN_KMOVW 0x19b
#define DZ_MN_KNOTB 0x19c
#define DZ_MN_KNOTD 0x19d
#define DZ_MN_KNOTQ 0x19e
#define DZ_MN_KNOTW 0x19f
#define DZ_MN_KORB 0x1a0
#define DZ_MN_KORD 0x1a1
#define DZ_MN_KORQ 0x1a2
#define DZ_MN_KORTESTB 0x1a3
#define DZ_MN_KORTESTD 0x1a4
#define DZ_MN_KORTESTQ 0x1a5
#define DZ_MN_KORTESTW 0x1a6
#define DZ_MN_KORW 0x1a7
#define DZ_MN_KSHIFTLB 0x1a8
#define DZ_MN_KSHIFTLD 0x1a9
#define DZ_MN_KSHIFTLQ 0x1aa
#define DZ_MN_KSHIFTLW 0x1ab
#define DZ_MN_KSHIFTRB 0x1ac
#define DZ_MN_KSHIFTRD 0x1ad
#define DZ_MN_KSHIFTRQ 0x1ae
#define DZ_MN_KSHIFTRW 0x1af
#define DZ_MN_KTESTB 0x1b0
#define DZ_MN_KTESTD 0x1b1
#define DZ_MN_KTESTQ 0x1b2
#define DZ_MN_KTESTW 0x1b3
#define DZ_MN_KUNPCKBW 0x1b4
#define DZ_MN_KUNPCKDQ 0x1b5
#define DZ_MN_KUNPCKWD 0x1b6
#define DZ_MN_KXNORB 0x1b7
#define DZ_MN_KXNORD 0x1b8
#define DZ_MN_KXNORQ 0x1b9
#define DZ_MN_KXNORW 0x1ba
#define DZ_MN_KXORB 0x1bb
#define DZ_MN_KXORD 0x1bc
#define DZ_MN_KXORQ 0x1bd
#define DZ_MN_KXORW 0x1be
#define DZ_MN_LAHF 0x1bf
#define DZ_MN_LAR 0x1c0
#define DZ_MN_LDDQU 0x1c1
#define DZ_MN_LDMXCSR 0x1c2
#define DZ_MN_LDS 0x1c3
#define DZ_MN_LDTILECFG 0x1c4
#define DZ_MN_LEA 0x1c5
#define DZ_MN_LEAVE 0x1c6
#define DZ_MN_LES 0x1c7
#define DZ_MN_LFENCE 0x1c8
#define DZ_MN_LFS 0x1c9
#define DZ_MN_LGDT 0x1ca
#define DZ_MN_LGS 0x1cb
#define DZ_MN_LIDT 0x1cc
#define DZ_MN_LKGS 0x1cd
#define DZ_MN_LLDT 0x1ce
#define DZ_MN_LLWPCB 0x1cf
#define DZ_MN_LMSW 0x1d0
#define DZ_MN_LOADIWKEY 0x1d1
#define DZ_MN_LODSB 0x1d2
#define DZ_MN_LODSD 0x1d3
#define DZ_MN_LODSQ 0x1d4
#define DZ_MN_LODSW 0x1d5
#define DZ_MN_LOOP 0x1d6
#define DZ_MN_LOOPE 0x1d7
#define DZ_MN_LOOPNE 0x1d8
#define DZ_MN_LSL 0x1d9
#define DZ_MN_LSS 0x1da
#define DZ_MN_LTR 0x1db
#define DZ_MN_LWPINS 0x1dc
#define DZ_MN_LWPVAL 0x1dd
#define DZ_MN_LZCNT 0x1de
#define DZ_MN_MASKMOVDQU 0x1df
#define DZ_MN_MASKMOVQ 0x1e0
#define DZ_MN_MAXPD 0x1e1
#define DZ_MN_MAXPS 0x1e2
#define DZ_MN_MAXSD 0x1e3
#define DZ_MN_MAXSS 0x1e4
#define DZ_MN_MCOMMIT 0x1e5
#define DZ_MN_MFENCE 0x1e6
#define DZ_MN_MINPD 0x1e7
#define DZ_MN_MINPS 0x1e8
#define DZ_MN_MINSD 0x1e9
#define DZ_MN_MINSS 0x1ea
#define DZ_MN_MONITOR 0x1eb
#define DZ_MN_MONITORX 0x1ec
#define DZ_MN_MONTMUL 0x1ed
#define DZ_MN_MOV 0x1ee
#define DZ_MN_MOVAPD 0x1ef
#define DZ_MN_MOVAPS 0x1f0
#define DZ_MN_MOVBE 0x1f1
#define DZ_MN_MOVD 0x1f2
#define DZ_MN_MOVDDUP 0x1f3
#define DZ_MN_MOVDIR64B 0x1f4
#define DZ_MN_MOVDIRI 0x1f5
#define DZ_MN_MOVDQ2Q 0x1f6
#define DZ_MN_MOVDQA 0x1f7
#define DZ_MN_MOVDQU 0x1f8
#define DZ_MN_MOVHLPS 0x1f9
#define DZ_MN_MOVHPD 0x1fa
#define DZ_MN_MOVHPS 0x1fb
#define DZ_MN_MOVLHPS 0x1fc
#define DZ_MN_MOVLPD 0x1fd
#define DZ_MN_MOVLPS 0x1fe
#define DZ_MN_MOVMSKPD 0x1ff
#define DZ_MN_MOVMSKPS 0x200
#define DZ_MN_MOVNTDQ 0x201
#define DZ_MN_MOVNTDQA 0x202
#define DZ_MN_MOVNTI 0x203
#define DZ_MN_MOVNTPD 0x204
#define DZ_MN_MOVNTPS 0x205
#define DZ_MN_MOVNTQ 0x206
#define DZ_MN_MOVNTSD 0x207
#define DZ_MN_MOVNTSS 0x208
#define DZ_MN_MOVQ 0x209
#define DZ_MN_MOVQ2DQ 0x20a
#define DZ_MN_MOVRS 0x20b
#define DZ_MN_MOVSB 0x20c
#define DZ_MN_MOVSD 0x20d
#define DZ_MN_MOVSD_XMM 0x20e
#define DZ_MN_MOVSHDUP 0x20f
#define DZ_MN_MOVSLDUP 0x210
#define DZ_MN_MOVSQ 0x211
#define DZ_MN_MOVSS 0x212
#define DZ_MN_MOVSW 0x213
#define DZ_MN_MOVSX 0x214
#define DZ_MN_MOVSXD 0x215
#define DZ_MN_MOVUPD 0x216
#define DZ_MN_MOVUPS 0x217
#define DZ_MN_MOVZX 0x218
#define DZ_MN_MOV_CR 0x219
#define DZ_MN_MOV_DR 0x21a
#define DZ_MN_MPSADBW 0x21b
#define DZ_MN_MUL 0x21c
#define DZ_MN_MULPD 0x21d
#define DZ_MN_MULPS 0x21e
#define DZ_MN_MULSD 0x21f
#define DZ_MN_MULSS 0x220
#define DZ_MN_MULX 0x221
#define DZ_MN_MWAIT 0x222
#define DZ_MN_MWAITX 0x223
#define DZ_MN_NEG 0x224
#define DZ_MN_NOP 0x225
#define DZ_MN_NOT 0x226
#define DZ_MN_OR 0x227
#define DZ_MN_ORPD 0x228
#define DZ_MN_ORPS 0x229
#define DZ_MN_OUT 0x22a
#define DZ_MN_OUTSB 0x22b
#define DZ_MN_OUTSD 0x22c
#define DZ_MN_OUTSW 0x22d
#define DZ_MN_PABSB 0x22e
#define DZ_MN_PABSD 0x22f
#define DZ_MN_PABSW 0x230
#define DZ_MN_PACKSSDW 0x231
#define DZ_MN_PACKSSWB 0x232
#define DZ_MN_PACKUSDW 0x233
#define DZ_MN_PACKUSWB 0x234
#define DZ_MN_PADDB 0x235
#define DZ_MN_PADDD 0x236
#define DZ_MN_PADDQ 0x237
#define DZ_MN_PADDSB 0x238
#define DZ_MN_PADDSW 0x239
#define DZ_MN_PADDUSB 0x23a
#define DZ_MN_PADDUSW 0x23b
#define DZ_MN_PADDW 0x23c
#define DZ_MN_PALIGNR 0x23d
#define DZ_MN_PAND 0x23e
#define DZ_MN_PANDN 0x23f
#define DZ_MN_PAUSE 0x240
#define DZ_MN_PAVGB 0x241
#define DZ_MN_PAVGUSB 0x242
#define DZ_MN_PAVGW 0x243
#define DZ_MN_PBLENDVB 0x244
#define DZ_MN_PBLENDW 0x245
#define DZ_MN_PBNDKB 0x246
#define DZ_MN_PCLMULQDQ 0x247
#define DZ_MN_PCMPEQB 0x248
#define DZ_MN_PCMPEQD 0x249
#define DZ_MN_PCMPEQQ 0x24a
#define DZ_MN_PCMPEQW 0x24b
#define DZ_MN_PCMPESTRI 0x24c
#define DZ_MN_PCMPESTRI64 0x24d
#define DZ_MN_PCMPESTRM 0x24e
#define DZ_MN_PCMPESTRM64 0x24f
#define DZ_MN_PCMPGTB 0x250
#define DZ_MN_PCMPGTD 0x251
#define DZ_MN_PCMPGTQ 0x252
#define DZ_MN_PCMPGTW 0x253
#define DZ_MN_PCMPISTRI 0x254
#define DZ_MN_PCMPISTRI64 0x255
#define DZ_MN_PCMPISTRM 0x256
#define DZ_MN_PCONFIG 0x257
#define DZ_MN_PDEP 0x258
#define DZ_MN_PEXT 0x259
#define DZ_MN_PEXTRB 0x25a
#define DZ_MN_PEXTRD 0x25b
#define DZ_MN_PEXTRQ 0x25c
#define DZ_MN_PEXTRW 0x25d
#define DZ_MN_PEXTRW_SSE4 0x25e
#define DZ_MN_PF2ID 0x25f
#define DZ_MN_PF2IW 0x260
#define DZ_MN_PFACC 0x261
#define DZ_MN_PFADD 0x262
#define DZ_MN_PFCMPEQ 0x263
#define DZ_MN_PFCMPGE 0x264
#define DZ_MN_PFCMPGT 0x265
#define DZ_MN_PFMAX 0x266
#define DZ_MN_PFMIN 0x267
#define DZ_MN_PFMUL 0x268
#define DZ_MN_PFNACC 0x269
#define DZ_MN_PFPNACC 0x26a
#define DZ_MN_PFRCP 0x26b
#define DZ_MN_PFRCPIT1 0x26c
#define DZ_MN_PFRCPIT2 0x26d
#define DZ_MN_PFRSQIT1 0x26e
#define DZ_MN_PFRSQRT 0x26f
#define DZ_MN_PFSUB 0x270
#define DZ_MN_PFSUBR 0x271
#define DZ_MN_PHADDD 0x272
#define DZ_MN_PHADDSW 0x273
#define DZ_MN_PHADDW 0x274
#define DZ_MN_PHMINPOSUW 0x275
#define DZ_MN_PHSUBD 0x276
#define DZ_MN_PHSUBSW 0x277
#define DZ_MN_PHSUBW 0x278
#define DZ_MN_PI2FD 0x279
#define DZ_MN_PI2FW 0x27a
#define DZ_MN_PINSRB 0x27b
#define DZ_MN_PINSRD 0x27c
#define DZ_MN_PINSRQ 0x27d
#define DZ_MN_PINSRW 0x27e
#define DZ_MN_PMADDUBSW 0x27f
#define DZ_MN_PMADDWD 0x280
#define DZ_MN_PMAXSB 0x281
#define DZ_MN_PMAXSD 0x282
#define DZ_MN_PMAXSW 0x283
#define DZ_MN_PMAXUB 0x284
#define DZ_MN_PMAXUD 0x285
#define DZ_MN_PMAXUW 0x286
#define DZ_MN_PMINSB 0x287
#define DZ_MN_PMINSD 0x288
#define DZ_MN_PMINSW 0x289
#define DZ_MN_PMINUB 0x28a
#define DZ_MN_PMINUD 0x28b
#define DZ_MN_PMINUW 0x28c
#define DZ_MN_PMOVMSKB 0x28d
#define DZ_MN_PMOVSXBD 0x28e
#define DZ_MN_PMOVSXBQ 0x28f
#define DZ_MN_PMOVSXBW 0x290
#define DZ_MN_PMOVSXDQ 0x291
#define DZ_MN_PMOVSXWD 0x292
#define DZ_MN_PMOVSXWQ 0x293
#define DZ_MN_PMOVZXBD 0x294
#define DZ_MN_PMOVZXBQ 0x295
#define DZ_MN_PMOVZXBW 0x296
#define DZ_MN_PMOVZXDQ 0x297
#define DZ_MN_PMOVZXWD 0x298
#define DZ_MN_PMOVZXWQ 0x299
#define DZ_MN_PMULDQ 0x29a
#define DZ_MN_PMULHRSW 0x29b
#define DZ_MN_PMULHRW 0x29c
#define DZ_MN_PMULHUW 0x29d
#define DZ_MN_PMULHW 0x29e
#define DZ_MN_PMULLD 0x29f
#define DZ_MN_PMULLW 0x2a0
#define DZ_MN_PMULUDQ 0x2a1
#define DZ_MN_POP 0x2a2
#define DZ_MN_POP2 0x2a3
#define DZ_MN_POP2P 0x2a4
#define DZ_MN_POPA 0x2a5
#define DZ_MN_POPAD 0x2a6
#define DZ_MN_POPCNT 0x2a7
#define DZ_MN_POPF 0x2a8
#define DZ_MN_POPFD 0x2a9
#define DZ_MN_POPFQ 0x2aa
#define DZ_MN_POPP 0x2ab
#define DZ_MN_POR 0x2ac
#define DZ_MN_PREFETCHIT0 0x2ad
#define DZ_MN_PREFETCHIT1 0x2ae
#define DZ_MN_PREFETCHNTA 0x2af
#define DZ_MN_PREFETCHRST2 0x2b0
#define DZ_MN_PREFETCHT0 0x2b1
#define DZ_MN_PREFETCHT1 0x2b2
#define DZ_MN_PREFETCHT2 0x2b3
#define DZ_MN_PREFETCHW 0x2b4
#define DZ_MN_PREFETCHWT1 0x2b5
#define DZ_MN_PREFETCH_EXCLUSIVE 0x2b6
#define DZ_MN_PREFETCH_RESERVED 0x2b7
#define DZ_MN_PSADBW 0x2b8
#define DZ_MN_PSHUFB 0x2b9
#define DZ_MN_PSHUFD 0x2ba
#define DZ_MN_PSHUFHW 0x2bb
#define DZ_MN_PSHUFLW 0x2bc
#define DZ_MN_PSHUFW 0x2bd
#define DZ_MN_PSIGNB 0x2be
#define DZ_MN_PSIGND 0x2bf
#define DZ_MN_PSIGNW 0x2c0
#define DZ_MN_PSLLD 0x2c1
#define DZ_MN_PSLLDQ 0x2c2
#define DZ_MN_PSLLQ 0x2c3
#define DZ_MN_PSLLW 0x2c4
#define DZ_MN_PSMASH 0x2c5
#define DZ_MN_PSRAD 0x2c6
#define DZ_MN_PSRAW 0x2c7
#define DZ_MN_PSRLD 0x2c8
#define DZ_MN_PSRLDQ 0x2c9
#define DZ_MN_PSRLQ 0x2ca
#define DZ_MN_PSRLW 0x2cb
#define DZ_MN_PSUBB 0x2cc
#define DZ_MN_PSUBD 0x2cd
#define DZ_MN_PSUBQ 0x2ce
#define DZ_MN_PSUBSB 0x2cf
#define DZ_MN_PSUBSW 0x2d0
#define DZ_MN_PSUBUSB 0x2d1
#define DZ_MN_PSUBUSW 0x2d2
#define DZ_MN_PSUBW 0x2d3
#define DZ_MN_PSWAPD 0x2d4
#define DZ_MN_PTEST 0x2d5
#define DZ_MN_PTWRITE 0x2d6
#define DZ_MN_PUNPCKHBW 0x2d7
#define DZ_MN_PUNPCKHDQ 0x2d8
#define DZ_MN_PUNPCKHQDQ 0x2d9
#define DZ_MN_PUNPCKHWD 0x2da
#define DZ_MN_PUNPCKLBW 0x2db
#define DZ_MN_PUNPCKLDQ 0x2dc
#define DZ_MN_PUNPCKLQDQ 0x2dd
#define DZ_MN_PUNPCKLWD 0x2de
#define DZ_MN_PUSH 0x2df
#define DZ_MN_PUSH2 0x2e0
#define DZ_MN_PUSH2P 0x2e1
#define DZ_MN_PUSHA 0x2e2
#define DZ_MN_PUSHAD 0x2e3
#define DZ_MN_PUSHF 0x2e4
#define DZ_MN_PUSHFD 0x2e5
#define DZ_MN_PUSHFQ 0x2e6
#define DZ_MN_PUSHP 0x2e7
#define DZ_MN_PVALIDATE 0x2e8
#define DZ_MN_PXOR 0x2e9
#define DZ_MN_RCL 0x2ea
#define DZ_MN_RCPPS 0x2eb
#define DZ_MN_RCPSS 0x2ec
#define DZ_MN_RCR 0x2ed
#define DZ_MN_RDFSBASE 0x2ee
#define DZ_MN_RDGSBASE 0x2ef
#define DZ_MN_RDMSR 0x2f0
#define DZ_MN_RDMSRLIST 0x2f1
#define DZ_MN_RDPID 0x2f2
#define DZ_MN_RDPKRU 0x2f3
#define DZ_MN_RDPMC 0x2f4
#define DZ_MN_RDPRU 0x2f5
#define DZ_MN_RDRAND 0x2f6
#define DZ_MN_RDSEED 0x2f7
#define DZ_MN_RDSSPD 0x2f8
#define DZ_MN_RDSSPQ 0x2f9
#define DZ_MN_RDTSC 0x2fa
#define DZ_MN_RDTSCP 0x2fb
#define DZ_MN_RET 0x2fc
#define DZ_MN_RET_FAR 0x2fd
#define DZ_MN_RMPADJUST 0x2fe
#define DZ_MN_RMPUPDATE 0x2ff
#define DZ_MN_ROL 0x300
#define DZ_MN_ROR 0x301
#define DZ_MN_RORX 0x302
#define DZ_MN_ROUNDPD 0x303
#define DZ_MN_ROUNDPS 0x304
#define DZ_MN_ROUNDSD 0x305
#define DZ_MN_ROUNDSS 0x306
#define DZ_MN_RSM 0x307
#define DZ_MN_RSQRTPS 0x308
#define DZ_MN_RSQRTSS 0x309
#define DZ_MN_RSTORSSP 0x30a
#define DZ_MN_SAHF 0x30b
#define DZ_MN_SALC 0x30c
#define DZ_MN_SAR 0x30d
#define DZ_MN_SARX 0x30e
#define DZ_MN_SAVEPREVSSP 0x30f
#define DZ_MN_SBB 0x310
#define DZ_MN_SCASB 0x311
#define DZ_MN_SCASD 0x312
#define DZ_MN_SCASQ 0x313
#define DZ_MN_SCASW 0x314
#define DZ_MN_SEAMCALL 0x315
#define DZ_MN_SEAMOPS 0x316
#define DZ_MN_SEAMRET 0x317
#define DZ_MN_SENDUIPI 0x318
#define DZ_MN_SERIALIZE 0x319
#define DZ_MN_SETO 0x31a
#define DZ_MN_SETNO 0x31b
#define DZ_MN_SETB 0x31c
#define DZ_MN_SETNB 0x31d
#define DZ_MN_SETZ 0x31e
#define DZ_MN_SETNZ 0x31f
#define DZ_MN_SETBE 0x320
#define DZ_MN_SETNBE 0x321
#define DZ_MN_SETS 0x322
#define DZ_MN_SETNS 0x323
#define DZ_MN_SETP 0x324
#define DZ_MN_SETNP 0x325
#define DZ_MN_SETL 0x326
#define DZ_MN_SETNL 0x327
#define DZ_MN_SETLE 0x328
#define DZ_MN_SETNLE 0x329
#define DZ_MN_SETSSBSY 0x32a
#define DZ_MN_SFENCE 0x32b
#define DZ_MN_SGDT 0x32c
#define DZ_MN_SHA1MSG1 0x32d
#define DZ_MN_SHA1MSG2 0x32e
#define DZ_MN_SHA1NEXTE 0x32f
#define DZ_MN_SHA1RNDS4 0x330
#define DZ_MN_SHA256MSG1 0x331
#define DZ_MN_SHA256MSG2 0x332
#define DZ_MN_SHA256RNDS2 0x333
#define DZ_MN_SHL 0x334
#define DZ_MN_SHLD 0x335
#define DZ_MN_SHLX 0x336
#define DZ_MN_SHR 0x337
#define DZ_MN_SHRD 0x338
#define DZ_MN_SHRX 0x339
#define DZ_MN_SHUFPD 0x33a
#define DZ_MN_SHUFPS 0x33b
#define DZ_MN_SIDT 0x33c
#define DZ_MN_SKINIT 0x33d
#define DZ_MN_SLDT 0x33e
#define DZ_MN_SLWPCB 0x33f
#define DZ_MN_SMSW 0x340
#define DZ_MN_SQRTPD 0x341
#define DZ_MN_SQRTPS 0x342
#define DZ_MN_SQRTSD 0x343
#define DZ_MN_SQRTSS 0x344
#define DZ_MN_STAC 0x345
#define DZ_MN_STC 0x346
#define DZ_MN_STD 0x347
#define DZ_MN_STGI 0x348
#define DZ_MN_STI 0x349
#define DZ_MN_STMXCSR 0x34a
#define DZ_MN_STOSB 0x34b
#define DZ_MN_STOSD 0x34c
#define DZ_MN_STOSQ 0x34d
#define DZ_MN_STOSW 0x34e
#define DZ_MN_STR 0x34f
#define DZ_MN_STTILECFG 0x350
#define DZ_MN_STUI 0x351
#define DZ_MN_SUB 0x352
#define DZ_MN_SUBPD 0x353
#define DZ_MN_SUBPS 0x354
#define DZ_MN_SUBSD 0x355
#define DZ_MN_SUBSS 0x356
#define DZ_MN_SWAPGS 0x357
#define DZ_MN_SYSCALL 0x358
#define DZ_MN_SYSCALL_AMD 0x359
#define DZ_MN_SYSENTER 0x35a
#define DZ_MN_SYSEXIT 0x35b
#define DZ_MN_SYSRET 0x35c
#define DZ_MN_SYSRET64 0x35d
#define DZ_MN_SYSRET_AMD 0x35e
#define DZ_MN_T1MSKC 0x35f
#define DZ_MN_TCMMIMFP16PS 0x360
#define DZ_MN_TCMMRLFP16PS 0x361
#define DZ_MN_TCVTROWD2PS 0x362
#define DZ_MN_TCVTROWPS2BF16H 0x363
#define DZ_MN_TCVTROWPS2BF16L 0x364
#define DZ_MN_TCVTROWPS2PHH 0x365
#define DZ_MN_TCVTROWPS2PHL 0x366
#define DZ_MN_TDCALL 0x367
#define DZ_MN_TDPBF16PS 0x368
#define DZ_MN_TDPBF8PS 0x369
#define DZ_MN_TDPBHF8PS 0x36a
#define DZ_MN_TDPBSSD 0x36b
#define DZ_MN_TDPBSUD 0x36c
#define DZ_MN_TDPBUSD 0x36d
#define DZ_MN_TDPBUUD 0x36e
#define DZ_MN_TDPFP16PS 0x36f
#define DZ_MN_TDPHBF8PS 0x370
#define DZ_MN_TDPHF8PS 0x371
#define DZ_MN_TEST 0x372
#define DZ_MN_TESTUI 0x373
#define DZ_MN_TILELOADD 0x374
#define DZ_MN_TILELOADDRS 0x375
#define DZ_MN_TILELOADDRST1 0x376
#define DZ_MN_TILELOADDT1 0x377
#define DZ_MN_TILEMOVCOL 0x378
#define DZ_MN_TILEMOVROW 0x379
#define DZ_MN_TILERELEASE 0x37a
#define DZ_MN_TILESTORED 0x37b
#define DZ_MN_TILEZERO 0x37c
#define DZ_MN_TLBSYNC 0x37d
#define DZ_MN_TOP1PD 0x37e
#define DZ_MN_TOP1PS 0x37f
#define DZ_MN_TOP2BF16PS 0x380
#define DZ_MN_TOP2PHPS 0x381
#define DZ_MN_TOP4BSSD 0x382
#define DZ_MN_TOP4BSUD 0x383
#define DZ_MN_TOP4BUSD 0x384
#define DZ_MN_TOP4BUUD 0x385
#define DZ_MN_TOP4MXBF8PS 0x386
#define DZ_MN_TOP4MXBHF8PS 0x387
#define DZ_MN_TOP4MXBSSPS 0x388
#define DZ_MN_TOP4MXBSUPS 0x389
#define DZ_MN_TOP4MXBUSPS 0x38a
#define DZ_MN_TOP4MXBUUPS 0x38b
#define DZ_MN_TOP4MXHBF8PS 0x38c
#define DZ_MN_TOP4MXHF8PS 0x38d
#define DZ_MN_TOP8FMXBF4PS 0x38e
#define DZ_MN_TOP8FMXNSSPS 0x38f
#define DZ_MN_TOP8FMXNSUPS 0x390
#define DZ_MN_TOP8FMXNUSPS 0x391
#define DZ_MN_TOP8FMXNUUPS 0x392
#define DZ_MN_TPAUSE 0x393
#define DZ_MN_TZCNT 0x394
#define DZ_MN_TZMSK 0x395
#define DZ_MN_UCOMISD 0x396
#define DZ_MN_UCOMISS 0x397
#define DZ_MN_UD0 0x398
#define DZ_MN_UD1 0x399
#define DZ_MN_UD2 0x39a
#define DZ_MN_UDB 0x39b
#define DZ_MN_UIRET 0x39c
#define DZ_MN_UMONITOR 0x39d
#define DZ_MN_UMWAIT 0x39e
#define DZ_MN_UNPCKHPD 0x39f
#define DZ_MN_UNPCKHPS 0x3a0
#define DZ_MN_UNPCKLPD 0x3a1
#define DZ_MN_UNPCKLPS 0x3a2
#define DZ_MN_URDMSR 0x3a3
#define DZ_MN_UWRMSR 0x3a4
#define DZ_MN_V4FMADDPS 0x3a5
#define DZ_MN_V4FMADDSS 0x3a6
#define DZ_MN_V4FNMADDPS 0x3a7
#define DZ_MN_V4FNMADDSS 0x3a8
#define DZ_MN_VADDBF16 0x3a9
#define DZ_MN_VADDPD 0x3aa
#define DZ_MN_VADDPH 0x3ab
#define DZ_MN_VADDPS 0x3ac
#define DZ_MN_VADDSD 0x3ad
#define DZ_MN_VADDSH 0x3ae
#define DZ_MN_VADDSS 0x3af
#define DZ_MN_VADDSUBPD 0x3b0
#define DZ_MN_VADDSUBPS 0x3b1
#define DZ_MN_VAESDEC 0x3b2
#define DZ_MN_VAESDECLAST 0x3b3
#define DZ_MN_VAESENC 0x3b4
#define DZ_MN_VAESENCLAST 0x3b5
#define DZ_MN_VAESIMC 0x3b6
#define DZ_MN_VAESKEYGENASSIST 0x3b7
#define DZ_MN_VALIGND 0x3b8
#define DZ_MN_VALIGNQ 0x3b9
#define DZ_MN_VANDNPD 0x3ba
#define DZ_MN_VANDNPS 0x3bb
#define DZ_MN_VANDPD 0x3bc
#define DZ_MN_VANDPS 0x3bd
#define DZ_MN_VBCSTNEBF162PS 0x3be
#define DZ_MN_VBCSTNESH2PS 0x3bf
#define DZ_MN_VBITREV 0x3c0
#define DZ_MN_VBLENDMPD 0x3c1
#define DZ_MN_VBLENDMPS 0x3c2
#define DZ_MN_VBLENDPD 0x3c3
#define DZ_MN_VBLENDPS 0x3c4
#define DZ_MN_VBLENDVPD 0x3c5
#define DZ_MN_VBLENDVPS 0x3c6
#define DZ_MN_VBMACOR16X16X16 0x3c7
#define DZ_MN_VBMACXOR16X16X16 0x3c8
#define DZ_MN_VBROADCASTF128 0x3c9
#define DZ_MN_VBROADCASTF32X2 0x3ca
#define DZ_MN_VBROADCASTF32X4 0x3cb
#define DZ_MN_VBROADCASTF32X8 0x3cc
#define DZ_MN_VBROADCASTF64X2 0x3cd
#define DZ_MN_VBROADCASTF64X4 0x3ce
#define DZ_MN_VBROADCASTI128 0x3cf
#define DZ_MN_VBROADCASTI32X2 0x3d0
#define DZ_MN_VBROADCASTI32X4 0x3d1
#define DZ_MN_VBROADCASTI32X8 0x3d2
#define DZ_MN_VBROADCASTI64X2 0x3d3
#define DZ_MN_VBROADCASTI64X4 0x3d4
#define DZ_MN_VBROADCASTSD 0x3d5
#define DZ_MN_VBROADCASTSS 0x3d6
#define DZ_MN_VCMPBF16 0x3d7
#define DZ_MN_VCMPPD 0x3d8
#define DZ_MN_VCMPPH 0x3d9
#define DZ_MN_VCMPPS 0x3da
#define DZ_MN_VCMPSD 0x3db
#define DZ_MN_VCMPSH 0x3dc
#define DZ_MN_VCMPSS 0x3dd
#define DZ_MN_VCOMISBF16 0x3de
#define DZ_MN_VCOMISD 0x3df
#define DZ_MN_VCOMISH 0x3e0
#define DZ_MN_VCOMISS 0x3e1
#define DZ_MN_VCOMPRESSPD 0x3e2
#define DZ_MN_VCOMPRESSPS 0x3e3
#define DZ_MN_VCOMXSD 0x3e4
#define DZ_MN_VCOMXSH 0x3e5
#define DZ_MN_VCOMXSS 0x3e6
#define DZ_MN_VCVT2BF162BF4S 0x3e7
#define DZ_MN_VCVT2BF162BF8 0x3e8
#define DZ_MN_VCVT2BF162BF8S 0x3e9
#define DZ_MN_VCVT2BF162HF8 0x3ea
#define DZ_MN_VCVT2BF162HF8S 0x3eb
#define DZ_MN_VCVT2BF162SNS 0x3ec
#define DZ_MN_VCVT2BF162UF8 0x3ed
#define DZ_MN_VCVT2BF162UF8S 0x3ee
#define DZ_MN_VCVT2BF162UNS 0x3ef
#define DZ_MN_VCVT2PH2BF4S 0x3f0
#define DZ_MN_VCVT2PH2BF8 0x3f1
#define DZ_MN_VCVT2PH2BF8S 0x3f2
#define DZ_MN_VCVT2PH2HF8 0x3f3
#define DZ_MN_VCVT2PH2HF8S 0x3f4
#define DZ_MN_VCVT2PH2SNS 0x3f5
#define DZ_MN_VCVT2PH2UNS 0x3f6
#define DZ_MN_VCVT2PS2PHX 0x3f7
#define DZ_MN_VCVTBF162BF4S 0x3f8
#define DZ_MN_VCVTBF162BF8 0x3f9
#define DZ_MN_VCVTBF162BF8S 0x3fa
#define DZ_MN_VCVTBF162HF8 0x3fb
#define DZ_MN_VCVTBF162HF8S 0x3fc
#define DZ_MN_VCVTBF162IBS 0x3fd
#define DZ_MN_VCVTBF162IUBS 0x3fe
#define DZ_MN_VCVTBF162SNS 0x3ff
#define DZ_MN_VCVTBF162UF8 0x400
#define DZ_MN_VCVTBF162UF8S 0x401
#define DZ_MN_VCVTBF162UNS 0x402
#define DZ_MN_VCVTBF42HF8 0x403
#define DZ_MN_VCVTBF62HF8 0x404
#define DZ_MN_VCVTBF82BF16 0x405
#define DZ_MN_VCVTBF82BF4S 0x406
#define DZ_MN_VCVTBF82BF6S 0x407
#define DZ_MN_VCVTBF82PS 0x408
#define DZ_MN_VCVTBIASBF162BF4S 0x409
#define DZ_MN_VCVTBIASBF162BF8 0x40a
#define DZ_MN_VCVTBIASBF162BF8S 0x40b
#define DZ_MN_VCVTBIASBF162HF8 0x40c
#define DZ_MN_VCVTBIASBF162HF8S 0x40d
#define DZ_MN_VCVTBIASPH2BF4S 0x40e
#define DZ_MN_VCVTBIASPH2BF8 0x40f
#define DZ_MN_VCVTBIASPH2BF8S 0x410
#define DZ_MN_VCVTBIASPH2HF8 0x411
#define DZ_MN_VCVTBIASPH2HF8S 0x412
#define DZ_MN_VCVTBIASPS2BF8 0x413
#define DZ_MN_VCVTBIASPS2BF8S 0x414
#define DZ_MN_VCVTBIASPS2HF8 0x415
#define DZ_MN_VCVTBIASPS2HF8S 0x416
#define DZ_MN_VCVTDQ2PD 0x417
#define DZ_MN_VCVTDQ2PH 0x418
#define DZ_MN_VCVTDQ2PS 0x419
#define DZ_MN_VCVTHF62HF8 0x41a
#define DZ_MN_VCVTHF82BF16 0x41b
#define DZ_MN_VCVTHF82BF4S 0x41c
#define DZ_MN_VCVTHF82HF6S 0x41d
#define DZ_MN_VCVTHF82PH 0x41e
#define DZ_MN_VCVTHF82PS 0x41f
#define DZ_MN_VCVTNE2PS2BF16 0x420
#define DZ_MN_VCVTNEEBF162PS 0x421
#define DZ_MN_VCVTNEEPH2PS 0x422
#define DZ_MN_VCVTNEOBF162PS 0x423
#define DZ_MN_VCVTNEOPH2PS 0x424
#define DZ_MN_VCVTNEPS2BF16 0x425
#define DZ_MN_VCVTPD2DQ 0x426
#define DZ_MN_VCVTPD2PH 0x427
#define DZ_MN_VCVTPD2PS 0x428
#define DZ_MN_VCVTPD2QQ 0x429
#define DZ_MN_VCVTPD2UDQ 0x42a
#define DZ_MN_VCVTPD2UQQ 0x42b
#define DZ_MN_VCVTPH2BF4S 0x42c
#define DZ_MN_VCVTPH2BF8 0x42d
#define DZ_MN_VCVTPH2BF8S 0x42e
#define DZ_MN_VCVTPH2DQ 0x42f
#define DZ_MN_VCVTPH2HF8 0x430
#define DZ_MN_VCVTPH2HF8S 0x431
#define DZ_MN_VCVTPH2IBS 0x432
#define DZ_MN_VCVTPH2IUBS 0x433
#define DZ_MN_VCVTPH2PD 0x434
#define DZ_MN_VCVTPH2PS 0x435
#define DZ_MN_VCVTPH2PSX 0x436
#define DZ_MN_VCVTPH2QQ 0x437
#define DZ_MN_VCVTPH2SNS 0x438
#define DZ_MN_VCVTPH2UDQ 0x439
#define DZ_MN_VCVTPH2UNS 0x43a
#define DZ_MN_VCVTPH2UQQ 0x43b
#define DZ_MN_VCVTPH2UW 0x43c
#define DZ_MN_VCVTPH2W 0x43d
#define DZ_MN_VCVTPS2BF8 0x43e
#define DZ_MN_VCVTPS2BF8S 0x43f
#define DZ_MN_VCVTPS2DQ 0x440
#define DZ_MN_VCVTPS2HF8 0x441
#define DZ_MN_VCVTPS2HF8S 0x442
#define DZ_MN_VCVTPS2IBS 0x443
#define DZ_MN_VCVTPS2IUBS 0x444
#define DZ_MN_VCVTPS2PD 0x445
#define DZ_MN_VCVTPS2PH 0x446
#define DZ_MN_VCVTPS2PHX 0x447
#define DZ_MN_VCVTPS2QQ 0x448
#define DZ_MN_VCVTPS2UDQ 0x449
#define DZ_MN_VCVTPS2UQQ 0x44a
#define DZ_MN_VCVTQQ2PD 0x44b
#define DZ_MN_VCVTQQ2PH 0x44c
#define DZ_MN_VCVTQQ2PS 0x44d
#define DZ_MN_VCVTROPS2HF8 0x44e
#define DZ_MN_VCVTROPS2HF8S 0x44f
#define DZ_MN_VCVTSD2SH 0x450
#define DZ_MN_VCVTSD2SI 0x451
#define DZ_MN_VCVTSD2SS 0x452
#define DZ_MN_VCVTSD2USI 0x453
#define DZ_MN_VCVTSH2SD 0x454
#define DZ_MN_VCVTSH2SI 0x455
#define DZ_MN_VCVTSH2SS 0x456
#define DZ_MN_VCVTSH2USI 0x457
#define DZ_MN_VCVTSI2SD 0x458
#define DZ_MN_VCVTSI2SH 0x459
#define DZ_MN_VCVTSI2SS 0x45a
#define DZ_MN_VCVTSS2SD 0x45b
#define DZ_MN_VCVTSS2SH 0x45c
#define DZ_MN_VCVTSS2SI 0x45d
#define DZ_MN_VCVTSS2USI 0x45e
#define DZ_MN_VCVTTBF162IBS 0x45f
#define DZ_MN_VCVTTBF162IUBS 0x460
#define DZ_MN_VCVTTPD2DQ 0x461
#define DZ_MN_VCVTTPD2DQS 0x462
#define DZ_MN_VCVTTPD2QQ 0x463
#define DZ_MN_VCVTTPD2QQS 0x464
#define DZ_MN_VCVTTPD2UDQ 0x465
#define DZ_MN_VCVTTPD2UDQS 0x466
#define DZ_MN_VCVTTPD2UQQ 0x467
#define DZ_MN_VCVTTPD2UQQS 0x468
#define DZ_MN_VCVTTPH2DQ 0x469
#define DZ_MN_VCVTTPH2IBS 0x46a
#define DZ_MN_VCVTTPH2IUBS 0x46b
#define DZ_MN_VCVTTPH2QQ 0x46c
#define DZ_MN_VCVTTPH2UDQ 0x46d
#define DZ_MN_VCVTTPH2UQQ 0x46e
#define DZ_MN_VCVTTPH2UW 0x46f
#define DZ_MN_VCVTTPH2W 0x470
#define DZ_MN_VCVTTPS2DQ 0x471
#define DZ_MN_VCVTTPS2DQS 0x472
#define DZ_MN_VCVTTPS2IBS 0x473
#define DZ_MN_VCVTTPS2IUBS 0x474
#define DZ_MN_VCVTTPS2QQ 0x475
#define DZ_MN_VCVTTPS2QQS 0x476
#define DZ_MN_VCVTTPS2UDQ 0x477
#define DZ_MN_VCVTTPS2UDQS 0x478
#define DZ_MN_VCVTTPS2UQQ 0x479
#define DZ_MN_VCVTTPS2UQQS 0x47a
#define DZ_MN_VCVTTSD2SI 0x47b
#define DZ_MN_VCVTTSD2SIS 0x47c
#define DZ_MN_VCVTTSD2USI 0x47d
#define DZ_MN_VCVTTSD2USIS 0x47e
#define DZ_MN_VCVTTSH2SI 0x47f
#define DZ_MN_VCVTTSH2USI 0x480
#define DZ_MN_VCVTTSS2SI 0x481
#define DZ_MN_VCVTTSS2SIS 0x482
#define DZ_MN_VCVTTSS2USI 0x483
#define DZ_MN_VCVTTSS2USIS 0x484
#define DZ_MN_VCVTUDQ2PD 0x485
#define DZ_MN_VCVTUDQ2PH 0x486
#define DZ_MN_VCVTUDQ2PS 0x487
#define DZ_MN_VCVTUQQ2PD 0x488
#define DZ_MN_VCVTUQQ2PH 0x489
#define DZ_MN_VCVTUQQ2PS 0x48a
#define DZ_MN_VCVTUSI2SD 0x48b
#define DZ_MN_VCVTUSI2SH 0x48c
#define DZ_MN_VCVTUSI2SS 0x48d
#define DZ_MN_VCVTUW2PH 0x48e
#define DZ_MN_VCVTW2PH 0x48f
#define DZ_MN_VDBPSADBW 0x490
#define DZ_MN_VDIVBF16 0x491
#define DZ_MN_VDIVPD 0x492
#define DZ_MN_VDIVPH 0x493
#define DZ_MN_VDIVPS 0x494
#define DZ_MN_VDIVSD 0x495
#define DZ_MN_VDIVSH 0x496
#define DZ_MN_VDIVSS 0x497
#define DZ_MN_VDPBF16PS 0x498
#define DZ_MN_VDPPD 0x499
#define DZ_MN_VDPPHPS 0x49a
#define DZ_MN_VDPPS 0x49b
#define DZ_MN_VERR 0x49c
#define DZ_MN_VERW 0x49d
#define DZ_MN_VEXP2PD 0x49e
#define DZ_MN_VEXP2PS 0x49f
#define DZ_MN_VEXPANDPD 0x4a0
#define DZ_MN_VEXPANDPS 0x4a1
#define DZ_MN_VEXTRACTF128 0x4a2
#define DZ_MN_VEXTRACTF32X4 0x4a3
#define DZ_MN_VEXTRACTF32X8 0x4a4
#define DZ_MN_VEXTRACTF64X2 0x4a5
#define DZ_MN_VEXTRACTF64X4 0x4a6
#define DZ_MN_VEXTRACTI128 0x4a7
#define DZ_MN_VEXTRACTI32X4 0x4a8
#define DZ_MN_VEXTRACTI32X8 0x4a9
#define DZ_MN_VEXTRACTI64X2 0x4aa
#define DZ_MN_VEXTRACTI64X4 0x4ab
#define DZ_MN_VEXTRACTPS 0x4ac
#define DZ_MN_VFCMADDCPH 0x4ad
#define DZ_MN_VFCMADDCSH 0x4ae
#define DZ_MN_VFCMULCPH 0x4af
#define DZ_MN_VFCMULCSH 0x4b0
#define DZ_MN_VFIXUPIMMPD 0x4b1
#define DZ_MN_VFIXUPIMMPS 0x4b2
#define DZ_MN_VFIXUPIMMSD 0x4b3
#define DZ_MN_VFIXUPIMMSS 0x4b4
#define DZ_MN_VFMADD132BF16 0x4b5
#define DZ_MN_VFMADD132PD 0x4b6
#define DZ_MN_VFMADD132PH 0x4b7
#define DZ_MN_VFMADD132PS 0x4b8
#define DZ_MN_VFMADD132SD 0x4b9
#define DZ_MN_VFMADD132SH 0x4ba
#define DZ_MN_VFMADD132SS 0x4bb
#define DZ_MN_VFMADD213BF16 0x4bc
#define DZ_MN_VFMADD213PD 0x4bd
#define DZ_MN_VFMADD213PH 0x4be
#define DZ_MN_VFMADD213PS 0x4bf
#define DZ_MN_VFMADD213SD 0x4c0
#define DZ_MN_VFMADD213SH 0x4c1
#define DZ_MN_VFMADD213SS 0x4c2
#define DZ_MN_VFMADD231BF16 0x4c3
#define DZ_MN_VFMADD231PD 0x4c4
#define DZ_MN_VFMADD231PH 0x4c5
#define DZ_MN_VFMADD231PS 0x4c6
#define DZ_MN_VFMADD231SD 0x4c7
#define DZ_MN_VFMADD231SH 0x4c8
#define DZ_MN_VFMADD231SS 0x4c9
#define DZ_MN_VFMADDCPH 0x4ca
#define DZ_MN_VFMADDCSH 0x4cb
#define DZ_MN_VFMADDPD 0x4cc
#define DZ_MN_VFMADDPS 0x4cd
#define DZ_MN_VFMADDSD 0x4ce
#define DZ_MN_VFMADDSS 0x4cf
#define DZ_MN_VFMADDSUB132PD 0x4d0
#define DZ_MN_VFMADDSUB132PH 0x4d1
#define DZ_MN_VFMADDSUB132PS 0x4d2
#define DZ_MN_VFMADDSUB213PD 0x4d3
#define DZ_MN_VFMADDSUB213PH 0x4d4
#define DZ_MN_VFMADDSUB213PS 0x4d5
#define DZ_MN_VFMADDSUB231PD 0x4d6
#define DZ_MN_VFMADDSUB231PH 0x4d7
#define DZ_MN_VFMADDSUB231PS 0x4d8
#define DZ_MN_VFMADDSUBPD 0x4d9
#define DZ_MN_VFMADDSUBPS 0x4da
#define DZ_MN_VFMSUB132BF16 0x4db
#define DZ_MN_VFMSUB132PD 0x4dc
#define DZ_MN_VFMSUB132PH 0x4dd
#define DZ_MN_VFMSUB132PS 0x4de
#define DZ_MN_VFMSUB132SD 0x4df
#define DZ_MN_VFMSUB132SH 0x4e0
#define DZ_MN_VFMSUB132SS 0x4e1
#define DZ_MN_VFMSUB213BF16 0x4e2
#define DZ_MN_VFMSUB213PD 0x4e3
#define DZ_MN_VFMSUB213PH 0x4e4
#define DZ_MN_VFMSUB213PS 0x4e5
#define DZ_MN_VFMSUB213SD 0x4e6
#define DZ_MN_VFMSUB213SH 0x4e7
#define DZ_MN_VFMSUB213SS 0x4e8
#define DZ_MN_VFMSUB231BF16 0x4e9
#define DZ_MN_VFMSUB231PD 0x4ea
#define DZ_MN_VFMSUB231PH 0x4eb
#define DZ_MN_VFMSUB231PS 0x4ec
#define DZ_MN_VFMSUB231SD 0x4ed
#define DZ_MN_VFMSUB231SH 0x4ee
#define DZ_MN_VFMSUB231SS 0x4ef
#define DZ_MN_VFMSUBADD132PD 0x4f0
#define DZ_MN_VFMSUBADD132PH 0x4f1
#define DZ_MN_VFMSUBADD132PS 0x4f2
#define DZ_MN_VFMSUBADD213PD 0x4f3
#define DZ_MN_VFMSUBADD213PH 0x4f4
#define DZ_MN_VFMSUBADD213PS 0x4f5
#define DZ_MN_VFMSUBADD231PD 0x4f6
#define DZ_MN_VFMSUBADD231PH 0x4f7
#define DZ_MN_VFMSUBADD231PS 0x4f8
#define DZ_MN_VFMSUBADDPD 0x4f9
#define DZ_MN_VFMSUBADDPS 0x4fa
#define DZ_MN_VFMSUBPD 0x4fb
#define DZ_MN_VFMSUBPS 0x4fc
#define DZ_MN_VFMSUBSD 0x4fd
#define DZ_MN_VFMSUBSS 0x4fe
#define DZ_MN_VFMULCPH 0x4ff
#define DZ_MN_VFMULCSH 0x500
#define DZ_MN_VFNMADD132BF16 0x501
#define DZ_MN_VFNMADD132PD 0x502
#define DZ_MN_VFNMADD132PH 0x503
#define DZ_MN_VFNMADD132PS 0x504
#define DZ_MN_VFNMADD132SD 0x505
#define DZ_MN_VFNMADD132SH 0x506
#define DZ_MN_VFNMADD132SS 0x507
#define DZ_MN_VFNMADD213BF16 0x508
#define DZ_MN_VFNMADD213PD 0x509
#define DZ_MN_VFNMADD213PH 0x50a
#define DZ_MN_VFNMADD213PS 0x50b
#define DZ_MN_VFNMADD213SD 0x50c
#define DZ_MN_VFNMADD213SH 0x50d
#define DZ_MN_VFNMADD213SS 0x50e
#define DZ_MN_VFNMADD231BF16 0x50f
#define DZ_MN_VFNMADD231PD 0x510
#define DZ_MN_VFNMADD231PH 0x511
#define DZ_MN_VFNMADD231PS 0x512
#define DZ_MN_VFNMADD231SD 0x513
#define DZ_MN_VFNMADD231SH 0x514
#define DZ_MN_VFNMADD231SS 0x515
#define DZ_MN_VFNMADDPD 0x516
#define DZ_MN_VFNMADDPS 0x517
#define DZ_MN_VFNMADDSD 0x518
#define DZ_MN_VFNMADDSS 0x519
#define DZ_MN_VFNMSUB132BF16 0x51a
#define DZ_MN_VFNMSUB132PD 0x51b
#define DZ_MN_VFNMSUB132PH 0x51c
#define DZ_MN_VFNMSUB132PS 0x51d
#define DZ_MN_VFNMSUB132SD 0x51e
#define DZ_MN_VFNMSUB132SH 0x51f
#define DZ_MN_VFNMSUB132SS 0x520
#define DZ_MN_VFNMSUB213BF16 0x521
#define DZ_MN_VFNMSUB213PD 0x522
#define DZ_MN_VFNMSUB213PH 0x523
#define DZ_MN_VFNMSUB213PS 0x524
#define DZ_MN_VFNMSUB213SD 0x525
#define DZ_MN_VFNMSUB213SH 0x526
#define DZ_MN_VFNMSUB213SS 0x527
#define DZ_MN_VFNMSUB231BF16 0x528
#define DZ_MN_VFNMSUB231PD 0x529
#define DZ_MN_VFNMSUB231PH 0x52a
#define DZ_MN_VFNMSUB231PS 0x52b
#define DZ_MN_VFNMSUB231SD 0x52c
#define DZ_MN_VFNMSUB231SH 0x52d
#define DZ_MN_VFNMSUB231SS 0x52e
#define DZ_MN_VFNMSUBPD 0x52f
#define DZ_MN_VFNMSUBPS 0x530
#define DZ_MN_VFNMSUBSD 0x531
#define DZ_MN_VFNMSUBSS 0x532
#define DZ_MN_VFPCLASSBF16 0x533
#define DZ_MN_VFPCLASSPD 0x534
#define DZ_MN_VFPCLASSPH 0x535
#define DZ_MN_VFPCLASSPS 0x536
#define DZ_MN_VFPCLASSSD 0x537
#define DZ_MN_VFPCLASSSH 0x538
#define DZ_MN_VFPCLASSSS 0x539
#define DZ_MN_VFRCZPD 0x53a
#define DZ_MN_VFRCZPS 0x53b
#define DZ_MN_VFRCZSD 0x53c
#define DZ_MN_VFRCZSS 0x53d
#define DZ_MN_VGATHERDPD 0x53e
#define DZ_MN_VGATHERDPS 0x53f
#define DZ_MN_VGATHERPF0DPD 0x540
#define DZ_MN_VGATHERPF0DPS 0x541
#define DZ_MN_VGATHERPF0QPD 0x542
#define DZ_MN_VGATHERPF0QPS 0x543
#define DZ_MN_VGATHERPF1DPD 0x544
#define DZ_MN_VGATHERPF1DPS 0x545
#define DZ_MN_VGATHERPF1QPD 0x546
#define DZ_MN_VGATHERPF1QPS 0x547
#define DZ_MN_VGATHERQPD 0x548
#define DZ_MN_VGATHERQPS 0x549
#define DZ_MN_VGETEXPBF16 0x54a
#define DZ_MN_VGETEXPPD 0x54b
#define DZ_MN_VGETEXPPH 0x54c
#define DZ_MN_VGETEXPPS 0x54d
#define DZ_MN_VGETEXPSD 0x54e
#define DZ_MN_VGETEXPSH 0x54f
#define DZ_MN_VGETEXPSS 0x550
#define DZ_MN_VGETMANTBF16 0x551
#define DZ_MN_VGETMANTPD 0x552
#define DZ_MN_VGETMANTPH 0x553
#define DZ_MN_VGETMANTPS 0x554
#define DZ_MN_VGETMANTSD 0x555
#define DZ_MN_VGETMANTSH 0x556
#define DZ_MN_VGETMANTSS 0x557
#define DZ_MN_VGF2P8AFFINEINVQB 0x558
#define DZ_MN_VGF2P8AFFINEQB 0x559
#define DZ_MN_VGF2P8MULB 0x55a
#define DZ_MN_VHADDPD 0x55b
#define DZ_MN_VHADDPS 0x55c
#define DZ_MN_VHSUBPD 0x55d
#define DZ_MN_VHSUBPS 0x55e
#define DZ_MN_VINSERTF128 0x55f
#define DZ_MN_VINSERTF32X4 0x560
#define DZ_MN_VINSERTF32X8 0x561
#define DZ_MN_VINSERTF64X2 0x562
#define DZ_MN_VINSERTF64X4 0x563
#define DZ_MN_VINSERTI128 0x564
#define DZ_MN_VINSERTI32X4 0x565
#define DZ_MN_VINSERTI32X8 0x566
#define DZ_MN_VINSERTI64X2 0x567
#define DZ_MN_VINSERTI64X4 0x568
#define DZ_MN_VINSERTPS 0x569
#define DZ_MN_VLDDQU 0x56a
#define DZ_MN_VLDMXCSR 0x56b
#define DZ_MN_VMASKMOVDQU 0x56c
#define DZ_MN_VMASKMOVPD 0x56d
#define DZ_MN_VMASKMOVPS 0x56e
#define DZ_MN_VMAXBF16 0x56f
#define DZ_MN_VMAXPD 0x570
#define DZ_MN_VMAXPH 0x571
#define DZ_MN_VMAXPS 0x572
#define DZ_MN_VMAXSD 0x573
#define DZ_MN_VMAXSH 0x574
#define DZ_MN_VMAXSS 0x575
#define DZ_MN_VMCALL 0x576
#define DZ_MN_VMCLEAR 0x577
#define DZ_MN_VMFUNC 0x578
#define DZ_MN_VMINBF16 0x579
#define DZ_MN_VMINMAXBF16 0x57a
#define DZ_MN_VMINMAXPD 0x57b
#define DZ_MN_VMINMAXPH 0x57c
#define DZ_MN_VMINMAXPS 0x57d
#define DZ_MN_VMINMAXSD 0x57e
#define DZ_MN_VMINMAXSH 0x57f
#define DZ_MN_VMINMAXSS 0x580
#define DZ_MN_VMINPD 0x581
#define DZ_MN_VMINPH 0x582
#define DZ_MN_VMINPS 0x583
#define DZ_MN_VMINSD 0x584
#define DZ_MN_VMINSH 0x585
#define DZ_MN_VMINSS 0x586
#define DZ_MN_VMLAUNCH 0x587
#define DZ_MN_VMLOAD 0x588
#define DZ_MN_VMMCALL 0x589
#define DZ_MN_VMOVAPD 0x58a
#define DZ_MN_VMOVAPS 0x58b
#define DZ_MN_VMOVD 0x58c
#define DZ_MN_VMOVDDUP 0x58d
#define DZ_MN_VMOVDQA 0x58e
#define DZ_MN_VMOVDQA32 0x58f
#define DZ_MN_VMOVDQA64 0x590
#define DZ_MN_VMOVDQU 0x591
#define DZ_MN_VMOVDQU16 0x592
#define DZ_MN_VMOVDQU32 0x593
#define DZ_MN_VMOVDQU64 0x594
#define DZ_MN_VMOVDQU8 0x595
#define DZ_MN_VMOVHLPS 0x596
#define DZ_MN_VMOVHPD 0x597
#define DZ_MN_VMOVHPS 0x598
#define DZ_MN_VMOVLHPS 0x599
#define DZ_MN_VMOVLPD 0x59a
#define DZ_MN_VMOVLPS 0x59b
#define DZ_MN_VMOVMSKPD 0x59c
#define DZ_MN_VMOVMSKPS 0x59d
#define DZ_MN_VMOVNTDQ 0x59e
#define DZ_MN_VMOVNTDQA 0x59f
#define DZ_MN_VMOVNTPD 0x5a0
#define DZ_MN_VMOVNTPS 0x5a1
#define DZ_MN_VMOVQ 0x5a2
#define DZ_MN_VMOVRSB 0x5a3
#define DZ_MN_VMOVRSD 0x5a4
#define DZ_MN_VMOVRSQ 0x5a5
#define DZ_MN_VMOVRSW 0x5a6
#define DZ_MN_VMOVSD 0x5a7
#define DZ_MN_VMOVSH 0x5a8
#define DZ_MN_VMOVSHDUP 0x5a9
#define DZ_MN_VMOVSLDUP 0x5aa
#define DZ_MN_VMOVSS 0x5ab
#define DZ_MN_VMOVUPD 0x5ac
#define DZ_MN_VMOVUPS 0x5ad
#define DZ_MN_VMOVW 0x5ae
#define DZ_MN_VMPSADBW 0x5af
#define DZ_MN_VMPTRLD 0x5b0
#define DZ_MN_VMPTRST 0x5b1
#define DZ_MN_VMREAD 0x5b2
#define DZ_MN_VMRESUME 0x5b3
#define DZ_MN_VMRUN 0x5b4
#define DZ_MN_VMSAVE 0x5b5
#define DZ_MN_VMULBF16 0x5b6
#define DZ_MN_VMULPD 0x5b7
#define DZ_MN_VMULPH 0x5b8
#define DZ_MN_VMULPS 0x5b9
#define DZ_MN_VMULSD 0x5ba
#define DZ_MN_VMULSH 0x5bb
#define DZ_MN_VMULSS 0x5bc
#define DZ_MN_VMWRITE 0x5bd
#define DZ_MN_VMXOFF 0x5be
#define DZ_MN_VMXON 0x5bf
#define DZ_MN_VORPD 0x5c0
#define DZ_MN_VORPS 0x5c1
#define DZ_MN_VP2INTERSECTD 0x5c2
#define DZ_MN_VP2INTERSECTQ 0x5c3
#define DZ_MN_VP4DPWSSD 0x5c4
#define DZ_MN_VP4DPWSSDS 0x5c5
#define DZ_MN_VPABSB 0x5c6
#define DZ_MN_VPABSD 0x5c7
#define DZ_MN_VPABSQ 0x5c8
#define DZ_MN_VPABSW 0x5c9
#define DZ_MN_VPACKSSDW 0x5ca
#define DZ_MN_VPACKSSWB 0x5cb
#define DZ_MN_VPACKUSDW 0x5cc
#define DZ_MN_VPACKUSWB 0x5cd
#define DZ_MN_VPADDB 0x5ce
#define DZ_MN_VPADDD 0x5cf
#define DZ_MN_VPADDQ 0x5d0
#define DZ_MN_VPADDSB 0x5d1
#define DZ_MN_VPADDSW 0x5d2
#define DZ_MN_VPADDUSB 0x5d3
#define DZ_MN_VPADDUSW 0x5d4
#define DZ_MN_VPADDW 0x5d5
#define DZ_MN_VPALIGNR 0x5d6
#define DZ_MN_VPAND 0x5d7
#define DZ_MN_VPANDD 0x5d8
#define DZ_MN_VPANDN 0x5d9
#define DZ_MN_VPANDND 0x5da
#define DZ_MN_VPANDNQ 0x5db
#define DZ_MN_VPANDQ 0x5dc
#define DZ_MN_VPAVGB 0x5dd
#define DZ_MN_VPAVGW 0x5de
#define DZ_MN_VPBLENDD 0x5df
#define DZ_MN_VPBLENDMB 0x5e0
#define DZ_MN_VPBLENDMD 0x5e1
#define DZ_MN_VPBLENDMQ 0x5e2
#define DZ_MN_VPBLENDMW 0x5e3
#define DZ_MN_VPBLENDVB 0x5e4
#define DZ_MN_VPBLENDW 0x5e5
#define DZ_MN_VPBROADCASTB 0x5e6
#define DZ_MN_VPBROADCASTD 0x5e7
#define DZ_MN_VPBROADCASTMB2Q 0x5e8
#define DZ_MN_VPBROADCASTMW2D 0x5e9
#define DZ_MN_VPBROADCASTQ 0x5ea
#define DZ_MN_VPBROADCASTW 0x5eb
#define DZ_MN_VPCLMULQDQ 0x5ec
#define DZ_MN_VPCMOV 0x5ed
#define DZ_MN_VPCMPB 0x5ee
#define DZ_MN_VPCMPD 0x5ef
#define DZ_MN_VPCMPEQB 0x5f0
#define DZ_MN_VPCMPEQD 0x5f1
#define DZ_MN_VPCMPEQQ 0x5f2
#define DZ_MN_VPCMPEQW 0x5f3
#define DZ_MN_VPCMPESTRI 0x5f4
#define DZ_MN_VPCMPESTRI64 0x5f5
#define DZ_MN_VPCMPESTRM 0x5f6
#define DZ_MN_VPCMPESTRM64 0x5f7
#define DZ_MN_VPCMPGTB 0x5f8
#define DZ_MN_VPCMPGTD 0x5f9
#define DZ_MN_VPCMPGTQ 0x5fa
#define DZ_MN_VPCMPGTW 0x5fb
#define DZ_MN_VPCMPISTRI 0x5fc
#define DZ_MN_VPCMPISTRI64 0x5fd
#define DZ_MN_VPCMPISTRM 0x5fe
#define DZ_MN_VPCMPQ 0x5ff
#define DZ_MN_VPCMPUB 0x600
#define DZ_MN_VPCMPUD 0x601
#define DZ_MN_VPCMPUQ 0x602
#define DZ_MN_VPCMPUW 0x603
#define DZ_MN_VPCMPW 0x604
#define DZ_MN_VPCOMB 0x605
#define DZ_MN_VPCOMD 0x606
#define DZ_MN_VPCOMPRESSB 0x607
#define DZ_MN_VPCOMPRESSD 0x608
#define DZ_MN_VPCOMPRESSQ 0x609
#define DZ_MN_VPCOMPRESSW 0x60a
#define DZ_MN_VPCOMQ 0x60b
#define DZ_MN_VPCOMUB 0x60c
#define DZ_MN_VPCOMUD 0x60d
#define DZ_MN_VPCOMUQ 0x60e
#define DZ_MN_VPCOMUW 0x60f
#define DZ_MN_VPCOMW 0x610
#define DZ_MN_VPCONFLICTD 0x611
#define DZ_MN_VPCONFLICTQ 0x612
#define DZ_MN_VPDPBSSD 0x613
#define DZ_MN_VPDPBSSDS 0x614
#define DZ_MN_VPDPBSUD 0x615
#define DZ_MN_VPDPBSUDS 0x616
#define DZ_MN_VPDPBUSD 0x617
#define DZ_MN_VPDPBUSDS 0x618
#define DZ_MN_VPDPBUUD 0x619
#define DZ_MN_VPDPBUUDS 0x61a
#define DZ_MN_VPDPWSSD 0x61b
#define DZ_MN_VPDPWSSDS 0x61c
#define DZ_MN_VPDPWSUD 0x61d
#define DZ_MN_VPDPWSUDS 0x61e
#define DZ_MN_VPDPWUSD 0x61f
#define DZ_MN_VPDPWUSDS 0x620
#define DZ_MN_VPDPWUUD 0x621
#define DZ_MN_VPDPWUUDS 0x622
#define DZ_MN_VPERM2F128 0x623
#define DZ_MN_VPERM2I128 0x624
#define DZ_MN_VPERMB 0x625
#define DZ_MN_VPERMD 0x626
#define DZ_MN_VPERMI2B 0x627
#define DZ_MN_VPERMI2D 0x628
#define DZ_MN_VPERMI2PD 0x629
#define DZ_MN_VPERMI2PS 0x62a
#define DZ_MN_VPERMI2Q 0x62b
#define DZ_MN_VPERMI2W 0x62c
#define DZ_MN_VPERMIL2PD 0x62d
#define DZ_MN_VPERMIL2PS 0x62e
#define DZ_MN_VPERMILPD 0x62f
#define DZ_MN_VPERMILPS 0x630
#define DZ_MN_VPERMPD 0x631
#define DZ_MN_VPERMPS 0x632
#define DZ_MN_VPERMQ 0x633
#define DZ_MN_VPERMT2B 0x634
#define DZ_MN_VPERMT2D 0x635
#define DZ_MN_VPERMT2PD 0x636
#define DZ_MN_VPERMT2PS 0x637
#define DZ_MN_VPERMT2Q 0x638
#define DZ_MN_VPERMT2W 0x639
#define DZ_MN_VPERMW 0x63a
#define DZ_MN_VPEXPANDB 0x63b
#define DZ_MN_VPEXPANDD 0x63c
#define DZ_MN_VPEXPANDQ 0x63d
#define DZ_MN_VPEXPANDW 0x63e
#define DZ_MN_VPEXTRB 0x63f
#define DZ_MN_VPEXTRD 0x640
#define DZ_MN_VPEXTRQ 0x641
#define DZ_MN_VPEXTRW 0x642
#define DZ_MN_VPEXTRW_C5 0x643
#define DZ_MN_VPGATHERDD 0x644
#define DZ_MN_VPGATHERDQ 0x645
#define DZ_MN_VPGATHERQD 0x646
#define DZ_MN_VPGATHERQQ 0x647
#define DZ_MN_VPHADDBD 0x648
#define DZ_MN_VPHADDBQ 0x649
#define DZ_MN_VPHADDBW 0x64a
#define DZ_MN_VPHADDD 0x64b
#define DZ_MN_VPHADDDQ 0x64c
#define DZ_MN_VPHADDSW 0x64d
#define DZ_MN_VPHADDUBD 0x64e
#define DZ_MN_VPHADDUBQ 0x64f
#define DZ_MN_VPHADDUBW 0x650
#define DZ_MN_VPHADDUDQ 0x651
#define DZ_MN_VPHADDUWD 0x652
#define DZ_MN_VPHADDUWQ 0x653
#define DZ_MN_VPHADDW 0x654
#define DZ_MN_VPHADDWD 0x655
#define DZ_MN_VPHADDWQ 0x656
#define DZ_MN_VPHMINPOSUW 0x657
#define DZ_MN_VPHSUBBW 0x658
#define DZ_MN_VPHSUBD 0x659
#define DZ_MN_VPHSUBDQ 0x65a
#define DZ_MN_VPHSUBSW 0x65b
#define DZ_MN_VPHSUBW 0x65c
#define DZ_MN_VPHSUBWD 0x65d
#define DZ_MN_VPINSRB 0x65e
#define DZ_MN_VPINSRD 0x65f
#define DZ_MN_VPINSRQ 0x660
#define DZ_MN_VPINSRW 0x661
#define DZ_MN_VPINTERLEAVEHB 0x662
#define DZ_MN_VPINTERLEAVEHW 0x663
#define DZ_MN_VPINTERLEAVELB 0x664
#define DZ_MN_VPINTERLEAVELW 0x665
#define DZ_MN_VPLZCNTD 0x666
#define DZ_MN_VPLZCNTQ 0x667
#define DZ_MN_VPMACSDD 0x668
#define DZ_MN_VPMACSDQH 0x669
#define DZ_MN_VPMACSDQL 0x66a
#define DZ_MN_VPMACSSDD 0x66b
#define DZ_MN_VPMACSSDQH 0x66c
#define DZ_MN_VPMACSSDQL 0x66d
#define DZ_MN_VPMACSSWD 0x66e
#define DZ_MN_VPMACSSWW 0x66f
#define DZ_MN_VPMACSWD 0x670
#define DZ_MN_VPMACSWW 0x671
#define DZ_MN_VPMADCSSWD 0x672
#define DZ_MN_VPMADCSWD 0x673
#define DZ_MN_VPMADD52HUQ 0x674
#define DZ_MN_VPMADD52LUQ 0x675
#define DZ_MN_VPMADDUBSW 0x676
#define DZ_MN_VPMADDWD 0x677
#define DZ_MN_VPMASKMOVD 0x678
#define DZ_MN_VPMASKMOVQ 0x679
#define DZ_MN_VPMAXSB 0x67a
#define DZ_MN_VPMAXSD 0x67b
#define DZ_MN_VPMAXSQ 0x67c
#define DZ_MN_VPMAXSW 0x67d
#define DZ_MN_VPMAXUB 0x67e
#define DZ_MN_VPMAXUD 0x67f
#define DZ_MN_VPMAXUQ 0x680
#define DZ_MN_VPMAXUW 0x681
#define DZ_MN_VPMINSB 0x682
#define DZ_MN_VPMINSD 0x683
#define DZ_MN_VPMINSQ 0x684
#define DZ_MN_VPMINSW 0x685
#define DZ_MN_VPMINUB 0x686
#define DZ_MN_VPMINUD 0x687
#define DZ_MN_VPMINUQ 0x688
#define DZ_MN_VPMINUW 0x689
#define DZ_MN_VPMLDSABFLYDQ 0x68a
#define DZ_MN_VPMOVB2M 0x68b
#define DZ_MN_VPMOVD2M 0x68c
#define DZ_MN_VPMOVDB 0x68d
#define DZ_MN_VPMOVDW 0x68e
#define DZ_MN_VPMOVM2B 0x68f
#define DZ_MN_VPMOVM2D 0x690
#define DZ_MN_VPMOVM2Q 0x691
#define DZ_MN_VPMOVM2W 0x692
#define DZ_MN_VPMOVMSKB 0x693
#define DZ_MN_VPMOVQ2M 0x694
#define DZ_MN_VPMOVQB 0x695
#define DZ_MN_VPMOVQD 0x696
#define DZ_MN_VPMOVQW 0x697
#define DZ_MN_VPMOVSDB 0x698
#define DZ_MN_VPMOVSDW 0x699
#define DZ_MN_VPMOVSQB 0x69a
#define DZ_MN_VPMOVSQD 0x69b
#define DZ_MN_VPMOVSQW 0x69c
#define DZ_MN_VPMOVSSDB 0x69d
#define DZ_MN_VPMOVSWB 0x69e
#define DZ_MN_VPMOVSXBD 0x69f
#define DZ_MN_VPMOVSXBQ 0x6a0
#define DZ_MN_VPMOVSXBW 0x6a1
#define DZ_MN_VPMOVSXDQ 0x6a2
#define DZ_MN_VPMOVSXWD 0x6a3
#define DZ_MN_VPMOVSXWQ 0x6a4
#define DZ_MN_VPMOVUSDB 0x6a5
#define DZ_MN_VPMOVUSDW 0x6a6
#define DZ_MN_VPMOVUSQB 0x6a7
#define DZ_MN_VPMOVUSQD 0x6a8
#define DZ_MN_VPMOVUSQW 0x6a9
#define DZ_MN_VPMOVUSWB 0x6aa
#define DZ_MN_VPMOVW2M 0x6ab
#define DZ_MN_VPMOVWB 0x6ac
#define DZ_MN_VPMOVZXBD 0x6ad
#define DZ_MN_VPMOVZXBQ 0x6ae
#define DZ_MN_VPMOVZXBW 0x6af
#define DZ_MN_VPMOVZXDQ 0x6b0
#define DZ_MN_VPMOVZXWD 0x6b1
#define DZ_MN_VPMOVZXWQ 0x6b2
#define DZ_MN_VPMULDQ 0x6b3
#define DZ_MN_VPMULHRSW 0x6b4
#define DZ_MN_VPMULHUW 0x6b5
#define DZ_MN_VPMULHW 0x6b6
#define DZ_MN_VPMULLD 0x6b7
#define DZ_MN_VPMULLQ 0x6b8
#define DZ_MN_VPMULLW 0x6b9
#define DZ_MN_VPMULTISHIFTQB 0x6ba
#define DZ_MN_VPMULUDQ 0x6bb
#define DZ_MN_VPOPCNTB 0x6bc
#define DZ_MN_VPOPCNTD 0x6bd
#define DZ_MN_VPOPCNTQ 0x6be
#define DZ_MN_VPOPCNTW 0x6bf
#define DZ_MN_VPOR 0x6c0
#define DZ_MN_VPORD 0x6c1
#define DZ_MN_VPORQ 0x6c2
#define DZ_MN_VPPERM 0x6c3
#define DZ_MN_VPROLD 0x6c4
#define DZ_MN_VPROLQ 0x6c5
#define DZ_MN_VPROLVD 0x6c6
#define DZ_MN_VPROLVQ 0x6c7
#define DZ_MN_VPRORD 0x6c8
#define DZ_MN_VPRORQ 0x6c9
#define DZ_MN_VPRORVD 0x6ca
#define DZ_MN_VPRORVQ 0x6cb
#define DZ_MN_VPROTB 0x6cc
#define DZ_MN_VPROTD 0x6cd
#define DZ_MN_VPROTQ 0x6ce
#define DZ_MN_VPROTW 0x6cf
#define DZ_MN_VPSADBW 0x6d0
#define DZ_MN_VPSCATTERDD 0x6d1
#define DZ_MN_VPSCATTERDQ 0x6d2
#define DZ_MN_VPSCATTERQD 0x6d3
#define DZ_MN_VPSCATTERQQ 0x6d4
#define DZ_MN_VPSHAB 0x6d5
#define DZ_MN_VPSHAD 0x6d6
#define DZ_MN_VPSHAQ 0x6d7
#define DZ_MN_VPSHAW 0x6d8
#define DZ_MN_VPSHLB 0x6d9
#define DZ_MN_VPSHLD 0x6da
#define DZ_MN_VPSHLDD 0x6db
#define DZ_MN_VPSHLDQ 0x6dc
#define DZ_MN_VPSHLDVD 0x6dd
#define DZ_MN_VPSHLDVQ 0x6de
#define DZ_MN_VPSHLDVW 0x6df
#define DZ_MN_VPSHLDW 0x6e0
#define DZ_MN_VPSHLQ 0x6e1
#define DZ_MN_VPSHLW 0x6e2
#define DZ_MN_VPSHRDD 0x6e3
#define DZ_MN_VPSHRDQ 0x6e4
#define DZ_MN_VPSHRDVD 0x6e5
#define DZ_MN_VPSHRDVQ 0x6e6
#define DZ_MN_VPSHRDVW 0x6e7
#define DZ_MN_VPSHRDW 0x6e8
#define DZ_MN_VPSHUFB 0x6e9
#define DZ_MN_VPSHUFBITQMB 0x6ea
#define DZ_MN_VPSHUFD 0x6eb
#define DZ_MN_VPSHUFHW 0x6ec
#define DZ_MN_VPSHUFLW 0x6ed
#define DZ_MN_VPSIGNB 0x6ee
#define DZ_MN_VPSIGND 0x6ef
#define DZ_MN_VPSIGNW 0x6f0
#define DZ_MN_VPSLLD 0x6f1
#define DZ_MN_VPSLLDQ 0x6f2
#define DZ_MN_VPSLLQ 0x6f3
#define DZ_MN_VPSLLVD 0x6f4
#define DZ_MN_VPSLLVQ 0x6f5
#define DZ_MN_VPSLLVW 0x6f6
#define DZ_MN_VPSLLW 0x6f7
#define DZ_MN_VPSRAD 0x6f8
#define DZ_MN_VPSRAQ 0x6f9
#define DZ_MN_VPSRAVD 0x6fa
#define DZ_MN_VPSRAVQ 0x6fb
#define DZ_MN_VPSRAVW 0x6fc
#define DZ_MN_VPSRAW 0x6fd
#define DZ_MN_VPSRLD 0x6fe
#define DZ_MN_VPSRLDQ 0x6ff
#define DZ_MN_VPSRLQ 0x700
#define DZ_MN_VPSRLVD 0x701
#define DZ_MN_VPSRLVQ 0x702
#define DZ_MN_VPSRLVW 0x703
#define DZ_MN_VPSRLW 0x704
#define DZ_MN_VPSUBB 0x705
#define DZ_MN_VPSUBD 0x706
#define DZ_MN_VPSUBQ 0x707
#define DZ_MN_VPSUBSB 0x708
#define DZ_MN_VPSUBSW 0x709
#define DZ_MN_VPSUBUSB 0x70a
#define DZ_MN_VPSUBUSW 0x70b
#define DZ_MN_VPSUBW 0x70c
#define DZ_MN_VPTERNLOGD 0x70d
#define DZ_MN_VPTERNLOGQ 0x70e
#define DZ_MN_VPTEST 0x70f
#define DZ_MN_VPTESTMB 0x710
#define DZ_MN_VPTESTMD 0x711
#define DZ_MN_VPTESTMQ 0x712
#define DZ_MN_VPTESTMW 0x713
#define DZ_MN_VPTESTNMB 0x714
#define DZ_MN_VPTESTNMD 0x715
#define DZ_MN_VPTESTNMQ 0x716
#define DZ_MN_VPTESTNMW 0x717
#define DZ_MN_VPUNPCKHBW 0x718
#define DZ_MN_VPUNPCKHDQ 0x719
#define DZ_MN_VPUNPCKHQDQ 0x71a
#define DZ_MN_VPUNPCKHWD 0x71b
#define DZ_MN_VPUNPCKLBW 0x71c
#define DZ_MN_VPUNPCKLDQ 0x71d
#define DZ_MN_VPUNPCKLQDQ 0x71e
#define DZ_MN_VPUNPCKLWD 0x71f
#define DZ_MN_VPXOR 0x720
#define DZ_MN_VPXORD 0x721
#define DZ_MN_VPXORQ 0x722
#define DZ_MN_VRANGEPD 0x723
#define DZ_MN_VRANGEPS 0x724
#define DZ_MN_VRANGESD 0x725
#define DZ_MN_VRANGESS 0x726
#define DZ_MN_VRCP14PD 0x727
#define DZ_MN_VRCP14PS 0x728
#define DZ_MN_VRCP14SD 0x729
#define DZ_MN_VRCP14SS 0x72a
#define DZ_MN_VRCP28PD 0x72b
#define DZ_MN_VRCP28PS 0x72c
#define DZ_MN_VRCP28SD 0x72d
#define DZ_MN_VRCP28SS 0x72e
#define DZ_MN_VRCPBF16 0x72f
#define DZ_MN_VRCPPH 0x730
#define DZ_MN_VRCPPS 0x731
#define DZ_MN_VRCPSH 0x732
#define DZ_MN_VRCPSS 0x733
#define DZ_MN_VREDUCEBF16 0x734
#define DZ_MN_VREDUCEPD 0x735
#define DZ_MN_VREDUCEPH 0x736
#define DZ_MN_VREDUCEPS 0x737
#define DZ_MN_VREDUCESD 0x738
#define DZ_MN_VREDUCESH 0x739
#define DZ_MN_VREDUCESS 0x73a
#define DZ_MN_VRNDSCALEBF16 0x73b
#define DZ_MN_VRNDSCALEPD 0x73c
#define DZ_MN_VRNDSCALEPH 0x73d
#define DZ_MN_VRNDSCALEPS 0x73e
#define DZ_MN_VRNDSCALESD 0x73f
#define DZ_MN_VRNDSCALESH 0x740
#define DZ_MN_VRNDSCALESS 0x741
#define DZ_MN_VROUNDPD 0x742
#define DZ_MN_VROUNDPS 0x743
#define DZ_MN_VROUNDSD 0x744
#define DZ_MN_VROUNDSS 0x745
#define DZ_MN_VRSQRT14PD 0x746
#define DZ_MN_VRSQRT14PS 0x747
#define DZ_MN_VRSQRT14SD 0x748
#define DZ_MN_VRSQRT14SS 0x749
#define DZ_MN_VRSQRT28PD 0x74a
#define DZ_MN_VRSQRT28PS 0x74b
#define DZ_MN_VRSQRT28SD 0x74c
#define DZ_MN_VRSQRT28SS 0x74d
#define DZ_MN_VRSQRTBF16 0x74e
#define DZ_MN_VRSQRTPH 0x74f
#define DZ_MN_VRSQRTPS 0x750
#define DZ_MN_VRSQRTSH 0x751
#define DZ_MN_VRSQRTSS 0x752
#define DZ_MN_VSCALEFBF16 0x753
#define DZ_MN_VSCALEFPD 0x754
#define DZ_MN_VSCALEFPH 0x755
#define DZ_MN_VSCALEFPS 0x756
#define DZ_MN_VSCALEFSD 0x757
#define DZ_MN_VSCALEFSH 0x758
#define DZ_MN_VSCALEFSS 0x759
#define DZ_MN_VSCATTERDPD 0x75a
#define DZ_MN_VSCATTERDPS 0x75b
#define DZ_MN_VSCATTERPF0DPD 0x75c
#define DZ_MN_VSCATTERPF0DPS 0x75d
#define DZ_MN_VSCATTERPF0QPD 0x75e
#define DZ_MN_VSCATTERPF0QPS 0x75f
#define DZ_MN_VSCATTERPF1DPD 0x760
#define DZ_MN_VSCATTERPF1DPS 0x761
#define DZ_MN_VSCATTERPF1QPD 0x762
#define DZ_MN_VSCATTERPF1QPS 0x763
#define DZ_MN_VSCATTERQPD 0x764
#define DZ_MN_VSCATTERQPS 0x765
#define DZ_MN_VSHA512MSG1 0x766
#define DZ_MN_VSHA512MSG2 0x767
#define DZ_MN_VSHA512RNDS2 0x768
#define DZ_MN_VSHUFF32X4 0x769
#define DZ_MN_VSHUFF64X2 0x76a
#define DZ_MN_VSHUFI32X4 0x76b
#define DZ_MN_VSHUFI64X2 0x76c
#define DZ_MN_VSHUFPD 0x76d
#define DZ_MN_VSHUFPS 0x76e
#define DZ_MN_VSM3MSG1 0x76f
#define DZ_MN_VSM3MSG2 0x770
#define DZ_MN_VSM3RNDS2 0x771
#define DZ_MN_VSM4KEY4 0x772
#define DZ_MN_VSM4RNDS4 0x773
#define DZ_MN_VSQRTBF16 0x774
#define DZ_MN_VSQRTPD 0x775
#define DZ_MN_VSQRTPH 0x776
#define DZ_MN_VSQRTPS 0x777
#define DZ_MN_VSQRTSD 0x778
#define DZ_MN_VSQRTSH 0x779
#define DZ_MN_VSQRTSS 0x77a
#define DZ_MN_VSTMXCSR 0x77b
#define DZ_MN_VSUBBF16 0x77c
#define DZ_MN_VSUBPD 0x77d
#define DZ_MN_VSUBPH 0x77e
#define DZ_MN_VSUBPS 0x77f
#define DZ_MN_VSUBSD 0x780
#define DZ_MN_VSUBSH 0x781
#define DZ_MN_VSUBSS 0x782
#define DZ_MN_VTESTPD 0x783
#define DZ_MN_VTESTPS 0x784
#define DZ_MN_VUCOMISD 0x785
#define DZ_MN_VUCOMISH 0x786
#define DZ_MN_VUCOMISS 0x787
#define DZ_MN_VUCOMXSD 0x788
#define DZ_MN_VUCOMXSH 0x789
#define DZ_MN_VUCOMXSS 0x78a
#define DZ_MN_VUNPACKB 0x78b
#define DZ_MN_VUNPCKHPD 0x78c
#define DZ_MN_VUNPCKHPS 0x78d
#define DZ_MN_VUNPCKLPD 0x78e
#define DZ_MN_VUNPCKLPS 0x78f
#define DZ_MN_VXORPD 0x790
#define DZ_MN_VXORPS 0x791
#define DZ_MN_VZEROALL 0x792
#define DZ_MN_VZEROUPPER 0x793
#define DZ_MN_WBINVD 0x794
#define DZ_MN_WBNOINVD 0x795
#define DZ_MN_WRFSBASE 0x796
#define DZ_MN_WRGSBASE 0x797
#define DZ_MN_WRMSR 0x798
#define DZ_MN_WRMSRLIST 0x799
#define DZ_MN_WRMSRNS 0x79a
#define DZ_MN_WRPKRU 0x79b
#define DZ_MN_WRSSD 0x79c
#define DZ_MN_WRSSQ 0x79d
#define DZ_MN_WRUSSD 0x79e
#define DZ_MN_WRUSSQ 0x79f
#define DZ_MN_XABORT 0x7a0
#define DZ_MN_XADD 0x7a1
#define DZ_MN_XBEGIN 0x7a2
#define DZ_MN_XCHG 0x7a3
#define DZ_MN_XCRYPTCBC 0x7a4
#define DZ_MN_XCRYPTCFB 0x7a5
#define DZ_MN_XCRYPTCTR 0x7a6
#define DZ_MN_XCRYPTECB 0x7a7
#define DZ_MN_XCRYPTOFB 0x7a8
#define DZ_MN_XEND 0x7a9
#define DZ_MN_XGETBV 0x7aa
#define DZ_MN_XLAT 0x7ab
#define DZ_MN_XOR 0x7ac
#define DZ_MN_XORPD 0x7ad
#define DZ_MN_XORPS 0x7ae
#define DZ_MN_XRESLDTRK 0x7af
#define DZ_MN_XRSTOR 0x7b0
#define DZ_MN_XRSTOR64 0x7b1
#define DZ_MN_XRSTORS 0x7b2
#define DZ_MN_XRSTORS64 0x7b3
#define DZ_MN_XSAVE 0x7b4
#define DZ_MN_XSAVE64 0x7b5
#define DZ_MN_XSAVEC 0x7b6
#define DZ_MN_XSAVEC64 0x7b7
#define DZ_MN_XSAVEOPT 0x7b8
#define DZ_MN_XSAVEOPT64 0x7b9
#define DZ_MN_XSAVES 0x7ba
#define DZ_MN_XSAVES64 0x7bb
#define DZ_MN_XSETBV 0x7bc
#define DZ_MN_XSHA1 0x7bd
#define DZ_MN_XSHA256 0x7be
#define DZ_MN_XSTORE 0x7bf
#define DZ_MN_XSUSLDTRK 0x7c0
#define DZ_MN_XTEST 0x7c1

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
 * Implemented so far: dz_version, dz_len, dz_decode.  The tables are spliced
 * between DZ_TABLES_BEGIN and DZ_TABLES_END by tools/dz_gen.py (PLAN.md,
 * section 6), together with the accessor macros DZ__T_*: the only code
 * that knows how a table is laid out.  The code after DZ_TABLES_END reads
 * the tables through those macros and nothing else.
 */

/*
 * DZ__X32: the host has no cheap 64-bit shift.  Code that shifts a 64-bit
 * value by a variable amount exists only under #ifndef DZ__X32; the other
 * branch reaches the same bytes with loads, so a 32-bit compiler never needs
 * a shift helper (__lshrdi3, _aullshr, __aeabi_llsr).
 * It is set before the tables because their accessors depend on it.
 */
#if !defined(DZ__X32) && !defined(__x86_64__) && !defined(_M_X64) && \
    !defined(__aarch64__) && !defined(_M_ARM64) && !defined(__LP64__) && \
    !defined(_WIN64)
#define DZ__X32
#endif

/* DZ_TABLES_BEGIN */
/*
 * Decode-side tables.  Generated by tools/dz_gen.py (dz_sel.py,
 * dz_tabs.py); do not edit, regenerate.
 *
 * Inputs: Intel XED v2026.11.29, 11243 patterns (Apache-2.0); 2 patterns from
 * tools/overlay/rows.dzo; feature switches from tools/overlay/vendor.dzo.
 * Rows: 2960 (+ 8 error rows = DZ__NROW 2968).  Mnemonic ids: 1985.
 * Bytes: 41555 (length tier 1816).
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
 * root     nd = root[rix[row * 32 + (op >> 3)] + (op & 7)]: [11:0] first
 *          row, [..:12] shape.
 * shp[]    [DZ__RCP_BITS-1:0] recipe r, above it the offset o:
 *          t = sel[o + (((fw & rcp[2r]) * rcp[2r+1]) >> rsh[r])].
 * sel[]    t < 0x78: row = first row + t.  0x78..0x7F: error row t & 7.
 *          t >= 0x80: probe once more with shape DZ__NTOP + (t & 0x7F).
 * row[]    [10:0] mnemonic base id, [17:11] validity record i for
 *          mod != 3, [24:18] for mod == 3, [63:32] class word (cls[]).
 *          Rows 0..7 are error rows (id = DZ_ERR_*), all zero.
 * cls[]    [0] condition-code fold, [4:1] operand-size policy,
 *          [7:5] EVEX kind, [13:8] disp8 tuple, [14] immediate is
 *          relative, [15] VSIB, [16] mod ignored, [17] rm ignored,
 *          [18] is4, [31:19] validity class v.
 * osz[]    Per operand-size policy: log2 of the operand size in bytes
 *          = (osz[policy] >> 2 * s) & 3, s = mode * 2 + operand-size
 *          prefix (+ 2 with W in 64-bit mode).
 * d8[]     Per disp8 tuple: log2 N = (d8[t] >> 3 * k) & 7, k = L'L, or
 *          3 when EVEX.b and DZ__D8_BCST; + 1 with W in 64-bit mode
 *          when DZ__D8_W.
 * vp, rv   i = vp[2v + (mod == 3)] (inline in row[]);
 *          d = (fw ^ rv[2i+1]) & rv[2i].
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
#define DZ__NROW           0xb98       /* rows, the 8 error rows included */
#define DZ__ROW_BIAS       0x8         /* first real row; rows below are DZ_ERR_* values */
#define DZ__ROW_UD_OPCODE  0x3         /* error row = DZ_ERR_UD_OPCODE */
#define DZ__ROW_UD_MODE    0x4         /* error row = DZ_ERR_UD_MODE */
#define DZ__ROW_UD_FILTER  0x5         /* error row = DZ_ERR_UD_FILTER */
#define DZ__ROW_UD_FEATURE 0x6         /* error row = DZ_ERR_UD_FEATURE */
#define DZ__NMNEM          0x7c2       /* mnemonic ids, DZ_MN_INVALID included */
#define DZ__LT_ROWS        0x5         /* 256-byte rows of lt */
#define DZ__LT_MAP1        0x200       /* offset of the legacy map 1 row in lt */
#define DZ__LT_ROW_MAP1    0x2         /* lt row of legacy map 1 */
#define DZ__LT_ROW_M64     0x1         /* lt row of legacy map 0 in 64-bit mode */
#define DZ__LT_MODRM       0x10        /* lt byte below 0x20: has ModRM */
#define DZ__LT_PREFIX      0x20        /* lt category 1 */
#define DZ__LT_REX         0x40        /* lt category 2 */
#define DZ__LT_ESC         0x60        /* lt category 3 */
#define DZ__LT_SPECIAL     0x80        /* lt category 4 */
#define DZ__LT_NONE        0xe0        /* lt category 7 */
#define DZ__ESC_0F         0x0         /* lt escape code */
#define DZ__ESC_0F38       0x1         /* lt escape code */
#define DZ__ESC_0F3A       0x2         /* lt escape code */
#define DZ__ESC_C4         0x3         /* lt escape code */
#define DZ__ESC_C5         0x4         /* lt escape code */
#define DZ__ESC_62         0x5         /* lt escape code */
#define DZ__ESC_8F         0x6         /* lt escape code */
#define DZ__ESC_D5         0x7         /* lt escape code */
#define DZ__LT_ESC_LEGACY  0x10        /* shape of C4 / C5 / 62 / 8F when not a prefix */
#define DZ__SK_MODRM1      0x0         /* slow kind */
#define DZ__SK_IBIB        0x1         /* slow kind */
#define DZ__SK_3DNOW       0x2         /* slow kind */
#define DZ__SK_UD0         0x3         /* slow kind */
#define DZ__SK_JMPABS      0x4         /* slow kind */
#define DZ__NONE_OPCODE    0x0         /* lt category 7: no such opcode */
#define DZ__NONE_MODE      0x1         /* lt category 7: other CPU modes only */
#define DZ__SM_ROW         0x20        /* sm low byte 0x20..0x7F: lt row + 0x20 */
#define DZ__NROOT          0x14        /* root rows (space, map) */
#define DZ__RIX_BITS       0x0         /* rix: dz_u16 array (0 = natural width) */
#define DZ__ROOT_BITS      0x0         /* root: dz_u32 array (0 = natural width) */
#define DZ__ROOT_SHAPE     0xc         /* root entry: shape = entry >> 12 */
#define DZ__ROOT_FIRST     0xfff       /* root entry: first row = entry & this */
#define DZ__NSHP           0x106       /* shapes */
#define DZ__NTOP           0xa9        /* first-probe shapes; the rest are second-probe */
#define DZ__SHP_BITS       0x0         /* width of a packed shp entry, 0 = dz_u16 */
#define DZ__RCP_BITS       0x7         /* shape: recipe = low bits, offset above */
#define DZ__NRCP           0x48        /* recipes */
#define DZ__NSEL           0x825       /* bytes of sel */
#define DZ__SEL_ERR        0x78        /* sel byte >= this: error row (byte & 7) */
#define DZ__SEL_LINK       0x80        /* sel byte bit: second probe */
#define DZ__ROW_WBITS      0x0         /* row: dz_u64 array (0 = natural width) */
#define DZ__ROW_MNEM       0x7ff       /* row word: mnemonic base id */
#define DZ__ROW_REC0       0xb         /* row word: validity record, mod != 3 */
#define DZ__ROW_REC1       0x12        /* row word: validity record, mod == 3 */
#define DZ__ROW_CW         0x20        /* row word: class word = word >> 32 */
#define DZ__NCLS           0xfa        /* classes */
#define DZ__CL_CC          0x0         /* class word: 1 bit */
#define DZ__CL_OSZ         0x1         /* class word: 4 bits */
#define DZ__CL_EVEX        0x5         /* class word: 3 bits */
#define DZ__CL_D8          0x8         /* class word: 6 bits */
#define DZ__CL_REL         0xe         /* class word: 1 bit */
#define DZ__CL_VSIB        0xf         /* class word: 1 bit */
#define DZ__CL_MODIGN      0x10        /* class word: 1 bit */
#define DZ__CL_RMIGN       0x11        /* class word: 1 bit */
#define DZ__CL_IS4         0x12        /* class word: 1 bit */
#define DZ__CL_VAL         0x13        /* class word: validity class */
#define DZ__NOSZ           0xb         /* operand-size policies (osz) */
#define DZ__ND8            0x23        /* disp8 tuples (d8) */
#define DZ__D8_W           0x1000      /* d8 word: one more doubling with W in 64-bit mode */
#define DZ__D8_BCST        0x2000      /* d8 word: field 3 applies when EVEX.b is set */
#define DZ__NVAL           0x75        /* validity classes (2 bytes each in vp) */
#define DZ__NREC           0x59        /* validity records (2 dz_u32 each in rv) */
#define DZ__FW_RM0         0x0         /* fw bit */
#define DZ__FW_RM1         0x1         /* fw bit */
#define DZ__FW_RM2         0x2         /* fw bit */
#define DZ__FW_REG0        0x3         /* fw bit */
#define DZ__FW_REG1        0x4         /* fw bit */
#define DZ__FW_REG2        0x5         /* fw bit */
#define DZ__FW_MOD3        0x6         /* fw bit */
#define DZ__FW_A67         0x7         /* fw bit */
#define DZ__FW_MODE0       0x8         /* fw bit */
#define DZ__FW_MODE1       0x9         /* fw bit */
#define DZ__FW_EA16        0xa         /* fw bit */
#define DZ__FW_EA64        0xb         /* fw bit */
#define DZ__FW_P66         0xc         /* fw bit */
#define DZ__FW_F2          0xd         /* fw bit */
#define DZ__FW_F3          0xe         /* fw bit */
#define DZ__FW_REX2        0xf         /* fw bit */
#define DZ__FW_PP0         0x10        /* fw bit */
#define DZ__FW_PP1         0x11        /* fw bit */
#define DZ__FW_B3          0x12        /* fw bit */
#define DZ__FW_B4          0x13        /* fw bit */
#define DZ__FW_AMD         0x16        /* fw bit */
#define DZ__FW_W           0x17        /* fw bit */
#define DZ__FW_MPX         0x1a        /* fw bit */
#define DZ__FW_NO_APX      0x1b        /* fw bit */
#define DZ__FW_NO_CET      0x1c        /* fw bit */
#define DZ__FW_NO_HINTS    0x1d        /* fw bit */
#define DZ__FW_NO_ABM      0x1e        /* fw bit */
#define DZ__FW_DOC_ONLY    0x1f        /* fw bit */
#define DZ__FW_V_NO_APX    0xc         /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_L0        0x1d        /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_AAANZ     0xd         /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_EVL3      0xe         /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_X4        0x12        /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_AAA0      0x18        /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_AAA1      0x19        /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_AAA2      0x1a        /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_V4        0x1b        /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_B         0x1c        /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_L1        0x1e        /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_V_Z         0x1f        /* fw bit, VEX / EVEX / XOP */
#define DZ__FW_FLAG_SHIFT  0xe         /* legacy flag bits = mode << this */
#define DZ__FW_FLAG_MASK   0xfe400000u /* ... & this */
#define DZ__FW_EXT_MASK    0xff870000u /* vector fw bits taken from ext */
#define DZ__FW_FEAT_L      0xfc400000u /* validity: feature bits */
#define DZ__FW_FEAT_V      0x1000      /* validity: feature bits */
#define DZ__FW_MODE        0xf00       /* validity: mode bits */

struct dz__tabs {
	dz_u64 row[2968];
	dz_u32 imm_k[64];
	dz_u32 rcp[144];
	dz_u32 cls[250];
	dz_u32 rv[178];
	dz_u32 shp[262];
	dz_u32 root[2224];
	dz_u16 osz[11];
	dz_u16 d8[35];
	dz_u16 pfx_set[22];
	dz_u16 pfx_clr[22];
	dz_u16 sm[64];
	dz_u16 rix[640];
	dz_u8  lt[1280];
	dz_u8  mrm[64];
	dz_u8  rsh[72];
	dz_u8  vp[234];
	dz_u8  sel[2085];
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
	/* row: row words */
	{
		0x0000000000000000u, 0x0000000000000000u, 0x0000000000000000u,
		0x0000000000000000u, 0x0000000000000000u, 0x0000000000000000u,
		0x0000000000000000u, 0x0000000000000000u, 0x0000000000000009u,
		0x0000000000000009u, 0x0000000000000009u, 0x0000000000000009u,
		0x0000000000000009u, 0x0000000000000009u, 0x0008000000040adfu,
		0x0008000000040aa2u, 0x0000000000000227u, 0x0000000000000227u,
		0x0000000000000227u, 0x0000000000000227u, 0x0000000000000227u,
		0x0000000000000227u, 0x0008000000040adfu, 0x0000000000000007u,
		0x0000000000000007u, 0x0000000000000007u, 0x0000000000000007u,
		0x0000000000000007u, 0x0000000000000007u, 0x0008000000040adfu,
		0x0008000000040aa2u, 0x0000000000000310u, 0x0000000000000310u,
		0x0000000000000310u, 0x0000000000000310u, 0x0000000000000310u,
		0x0000000000000310u, 0x0008000000040adfu, 0x0008000000040aa2u,
		0x000000000000001fu, 0x000000000000001fu, 0x000000000000001fu,
		0x000000000000001fu, 0x000000000000001fu, 0x000000000000001fu,
		0x00080000000408d8u, 0x0000000000000352u, 0x0000000000000352u,
		0x0000000000000352u, 0x0000000000000352u, 0x0000000000000352u,
		0x0000000000000352u, 0x00080000000408d9u, 0x00000000000007acu,
		0x00000000000007acu, 0x00000000000007acu, 0x00000000000007acu,
		0x00000000000007acu, 0x00000000000007acu, 0x0008000000040801u,
		0x000000000000008fu, 0x000000000000008fu, 0x000000000000008fu,
		0x000000000000008fu, 0x000000000000008fu, 0x000000000000008fu,
		0x0008000000040806u, 0x0008000000040960u, 0x00080000000408dau,
		0x00000006000002dfu, 0x00100000000812e7u, 0x00000006000002a2u,
		0x00100000000812abu, 0x0008000000040ae2u, 0x0008000000040ae3u,
		0x0008000000040aa5u, 0x0008000000040aa6u, 0x00180000000c083fu,
		0x0008000000040826u, 0x0020000000102215u, 0x00000006000002dfu,
		0x000000000000015eu, 0x00000006000002dfu, 0x000000000000015eu,
		0x0000000000000163u, 0x0000000000000167u, 0x0000000000000164u,
		0x000000000000022bu, 0x000000000000022du, 0x000000000000022cu,
		0x0028400d0014297bu, 0x0000000000000009u, 0x0000000000000227u,
		0x0000000000000007u, 0x0000000000000310u, 0x000000000000001fu,
		0x0000000000000352u, 0x00000000000007acu, 0x000000000000008fu,
		0x0000000000000009u, 0x0000000000000227u, 0x0000000000000007u,
		0x0000000000000310u, 0x000000000000001fu, 0x0000000000000352u,
		0x00000000000007acu, 0x000000000000008fu, 0x0030000000183009u,
		0x0030000000183227u, 0x0030000000183007u, 0x0030000000183310u,
		0x003000000018301fu, 0x0030000000183352u, 0x00300000001837acu,
		0x003000000018308fu, 0x0000000000000009u, 0x0000000000000227u,
		0x0000000000000007u, 0x0000000000000310u, 0x000000000000001fu,
		0x0000000000000352u, 0x00000000000007acu, 0x000000000000008fu,
		0x0000000000000372u, 0x0000000000000372u, 0x00000000000007a3u,
		0x00000000000007a3u, 0x00000000000001eeu, 0x00000000000001eeu,
		0x00000000000001eeu, 0x00000000000001eeu, 0x00000000000001eeu,
		0x00380000000c01c5u, 0x00000000000001eeu, 0x00000006000002a2u,
		0x00400000001c3a25u, 0x0000000000000240u, 0x00000000000007a3u,
		0x000000000000004eu, 0x00000000000000d7u, 0x0020000000102060u,
		0x00000000000000d6u, 0x000000000000005fu, 0x00200000001020aeu,
		0x000800000004084du, 0x0000000000000148u, 0x00000000000002e4u,
		0x0008000000040ae5u, 0x00200006001022e6u, 0x00000000000002a8u,
		0x0008000000040aa9u, 0x00200006001022aau, 0x000000000000030bu,
		0x00000000000001bfu, 0x00280000001429eeu, 0x00280000001429eeu,
		0x0048000000204179u, 0x00280000001429eeu, 0x00280000001429eeu,
		0x0028000000142a0cu, 0x0028000000142a13u, 0x0028000000142a0du,
		0x0050000000244a11u, 0x00280000001428a0u, 0x00280000001428a5u,
		0x00280000001428a1u, 0x00500000002448a3u, 0x0028000000142b72u,
		0x0028000000142b72u, 0x0028000000142b4bu, 0x0028000000142b4eu,
		0x0028000000142b4cu, 0x0050000000244b4du, 0x00280000001429d2u,
		0x00280000001429d5u, 0x00280000001429d3u, 0x00500000002449d4u,
		0x0028000000142b11u, 0x0028000000142b14u, 0x0028000000142b12u,
		0x0050000000244b13u, 0x00000000000001eeu, 0x00000000000001eeu,
		0x0000000000000300u, 0x0000000000000301u, 0x00000000000002eau,
		0x00000000000002edu, 0x0000000000000334u, 0x0000000000000337u,
		0x0058000000285334u, 0x000000000000030du, 0x0000000000000300u,
		0x0000000000000301u, 0x00000000000002eau, 0x00000000000002edu,
		0x0000000000000334u, 0x0000000000000337u, 0x0058000000285334u,
		0x000000000000030du, 0x0000000a000002fcu, 0x0000000a000002fcu,
		0x00180000000c09c7u, 0x00180000000c09c3u, 0x00000000000001eeu,
		0x0060000000005fa0u, 0x00000000000001eeu, 0x0060400000005fa2u,
		0x00000006000000ecu, 0x00000006000001c6u, 0x00000000000002fdu,
		0x00000000000002fdu, 0x000000000000016au, 0x0000000000000168u,
		0x000800000004096bu, 0x0000000000000173u, 0x0000000000000174u,
		0x0020000000102175u, 0x0000000000000300u, 0x0000000000000301u,
		0x00000000000002eau, 0x00000000000002edu, 0x0000000000000334u,
		0x0000000000000337u, 0x0068000000280334u, 0x000000000000030du,
		0x0000000000000300u, 0x0000000000000301u, 0x00000000000002eau,
		0x00000000000002edu, 0x0000000000000334u, 0x0000000000000337u,
		0x0068000000280334u, 0x000000000000030du, 0x0000000000000300u,
		0x0000000000000301u, 0x00000000000002eau, 0x00000000000002edu,
		0x0000000000000334u, 0x0000000000000337u, 0x0058000000285334u,
		0x000000000000030du, 0x0000000000000300u, 0x0000000000000301u,
		0x00000000000002eau, 0x00000000000002edu, 0x0000000000000334u,
		0x0000000000000337u, 0x0058000000285334u, 0x000000000000030du,
		0x0008000000040804u, 0x0008000000040802u, 0x003000000018330cu,
		0x002000000010239bu, 0x00000000000007abu, 0x00380000000c00f3u,
		0x0000000000000127u, 0x0000000000000100u, 0x0000000000000103u,
		0x000000000000013eu, 0x0000000000000140u, 0x0000000000000108u,
		0x000000000000010au, 0x00600000000058f3u, 0x000000000000011du,
		0x00380000000c013bu, 0x00380000000c013cu, 0x00380000000c0120u,
		0x00380000000c011fu, 0x00380000000c012eu, 0x00380000000c012du,
		0x006000000000594au, 0x006000000000592bu, 0x007000000028593du,
		0x00600000000058f7u, 0x00600000000058f2u, 0x0060000000005942u,
		0x0060000000005949u, 0x006000000000591eu, 0x0060000000005922u,
		0x0060000000005921u, 0x0060000000005925u, 0x0060000000005923u,
		0x0060000000005924u, 0x0060000000005926u, 0x00600000000058f1u,
		0x0060000000005950u, 0x0060000000005933u, 0x0060000000005930u,
		0x006000000000594fu, 0x0060000000005932u, 0x0060000000005906u,
		0x0060000000005917u, 0x0060000000005931u, 0x0060000000005951u,
		0x006000000000593au, 0x0060000000005939u, 0x0060000000005934u,
		0x0060000000005936u, 0x0060000000005938u, 0x0060000000005905u,
		0x00380000000c0110u, 0x00380000000c0116u, 0x00380000000c0111u,
		0x00380000000c0112u, 0x00380000000c011bu, 0x00380000000c011cu,
		0x00380000000c0113u, 0x00380000000c0114u, 0x00600000000058f8u,
		0x00600000000058fau, 0x00600000000058f9u, 0x00600000000058ffu,
		0x0060000000005947u, 0x00380000000c0115u, 0x00380000000c011au,
		0x00380000000c0118u, 0x00380000000c0119u, 0x00380000000c011du,
		0x00380000000c013cu, 0x00600000000058fbu, 0x00600000000058fdu,
		0x00600000000058fcu, 0x00600000000058feu, 0x007000000028590du,
		0x0070000000285907u, 0x0060000000005929u, 0x006000000000592au,
		0x0070000000285937u, 0x0060000000005944u, 0x0060000000005901u,
		0x00380000000c00f3u, 0x00380000000c0127u, 0x0068000000280100u,
		0x0068000000280103u, 0x00380000000c013eu, 0x00380000000c0140u,
		0x00380000000c0108u, 0x00380000000c010au, 0x00600000000058f3u,
		0x0060000000005927u, 0x0060000000005940u, 0x006000000000593eu,
		0x006000000000590au, 0x0060000000005908u, 0x00380000000c011du,
		0x00380000000c011au, 0x000000000000013bu, 0x000000000000013cu,
		0x00380000000c0135u, 0x00380000000c012cu, 0x00380000000c012fu,
		0x006000000000590eu, 0x007000000028594au, 0x0060000000005943u,
		0x0060000000005946u, 0x00380000000c0110u, 0x00380000000c0116u,
		0x00380000000c0111u, 0x00380000000c0112u, 0x00380000000c011bu,
		0x00380000000c011cu, 0x00380000000c0113u, 0x00380000000c0114u,
		0x00600000000058f4u, 0x0060000000005928u, 0x0070000000285903u,
		0x0060000000005904u, 0x0060000000005941u, 0x006000000000593fu,
		0x006000000000590bu, 0x0060000000005909u, 0x00380000000c0115u,
		0x00380000000c011au, 0x00380000000c0118u, 0x00380000000c0119u,
		0x00380000000c00f5u, 0x00380000000c0115u, 0x00380000000c00f6u,
		0x00380000000c0119u, 0x007000000028590fu, 0x007000000028594au,
		0x007000000028593cu, 0x007000000028593cu, 0x006000000000592fu,
		0x0060000000005945u, 0x0060000000005902u, 0x0028400a001429d8u,
		0x0028400a001429d7u, 0x0028400a001429d6u, 0x0078400c00306177u,
		0x0080400000346976u, 0x0088400c0038718bu, 0x002800000014295fu,
		0x002800120014295fu, 0x0028000000142a2au, 0x0028001200142a2au,
		0x002840080014284cu, 0x0028400c00142978u, 0x000800000004097au,
		0x0028400c00142978u, 0x002800000014295fu, 0x002800120014295fu,
		0x0028000000142a2au, 0x0028001200142a2au, 0x0000000000000169u,
		0x0000000000000158u, 0x000000000000007eu, 0x0000000000000372u,
		0x0058000000285372u, 0x0000000000000226u, 0x0000000000000224u,
		0x000000000000021cu, 0x000000000000015eu, 0x00000000000000dbu,
		0x000000000000015du, 0x0000000000000372u, 0x0058000000285372u,
		0x0000000000000226u, 0x0000000000000224u, 0x000000000000021cu,
		0x000000000000015eu, 0x00000000000000dbu, 0x000000000000015du,
		0x0000000000000072u, 0x0000000000000346u, 0x0000000000000078u,
		0x0000000000000349u, 0x0000000000000073u, 0x0000000000000347u,
		0x0000000000000160u, 0x00000000000000dau, 0x0000000000000160u,
		0x00000000000000dau, 0x0000000a0000004cu, 0x00380000000c004du,
		0x0000000a00000178u, 0x00380000000c017au, 0x00000006000002dfu,
		0x000000000000033eu, 0x000000000000034fu, 0x00000000000001ceu,
		0x00000000000001dbu, 0x000000000000049cu, 0x000000000000049du,
		0x00200000001021cdu, 0x0038000c000c032cu, 0x0038000c000c033cu,
		0x0038000c000c01cau, 0x0038000c000c01ccu, 0x0000000000000340u,
		0x00000000000001d0u, 0x00380000000c016eu, 0x00600000000058e5u,
		0x0060000000005d76u, 0x0060000000005d87u, 0x0060000000005db3u,
		0x0060000000005dbeu, 0x0060000000005a57u, 0x0060000000005f9au,
		0x0090000000105a46u, 0x00600000000059ebu, 0x0060000000005a22u,
		0x0060000000005871u, 0x0060000000005b45u, 0x00600000000058e3u,
		0x0060000000005faau, 0x0060000000005fbcu, 0x0060000000005d78u,
		0x0060000000005fa9u, 0x0060000000005fc1u, 0x00600000000058e4u,
		0x0060000000005db4u, 0x0060000000005d89u, 0x0060000000005d88u,
		0x0060000000005db5u, 0x0060000000005b48u, 0x0060000000005877u,
		0x0060000000005b3du, 0x006000000000596fu, 0x0060000000005b19u,
		0x0060000000005af3u, 0x0060000000005f9bu, 0x0090000000105b57u,
		0x0060000000005afbu, 0x00600000000059ecu, 0x0060000000005a23u,
		0x006000000000587du, 0x0060000000005af5u, 0x00980000003c5970u,
		0x0060000000005b7du, 0x0060001400005b67u, 0x0090001400105b17u,
		0x0090001400105b16u, 0x0090001400105b15u, 0x00380000000c030au,
		0x0090000000105f99u, 0x00900006001058eeu, 0x0060000000005b2au,
		0x0060000000005b0fu, 0x0090000000105b9cu, 0x0090000000105b73u,
		0x009000000010587bu, 0x0090000000105b51u, 0x00600000000059e5u,
		0x0090000000105afeu, 0x0090000000105ac5u, 0x0090000000105af1u,
		0x00900006001058edu, 0x0060000000005fc0u, 0x0060000000005fafu,
		0x0090000000105affu, 0x0060000000005ae8u, 0x00000000000001c0u,
		0x00000000000001d9u, 0x0008000e00040b59u, 0x0020000c00102358u,
		0x000000000000007au, 0x0008000000040b5eu, 0x002000000010235cu,
		0x002000000010235du, 0x000000000000016cu, 0x0000000000000794u,
		0x0000000000000795u, 0x000000000000039au, 0x00a00000000c82b6u,
		0x00a00000000c82b4u, 0x00a00000000c82b5u, 0x00a00000000c82b4u,
		0x00a00000000c82b7u, 0x00a00000000c82b7u, 0x00a00000000c82b7u,
		0x00a00000000c82b7u, 0x0060000000005a25u, 0x00a80000000c8a25u,
		0x000000000000010cu, 0x0000000000000217u, 0x0000001400000216u,
		0x0000000e00000212u, 0x0000000e0000020eu, 0x0000000000000217u,
		0x0000001400000216u, 0x0000000e00000212u, 0x0000000e0000020eu,
		0x00380000000c01feu, 0x00600000000059f9u, 0x00380014000c01fdu,
		0x0000000e00000210u, 0x0000000e000001f3u, 0x00380000000c01feu,
		0x00380014000c01fdu, 0x00000000000003a2u, 0x00000014000003a1u,
		0x00000000000003a0u, 0x000000140000039fu, 0x00380000000c01fbu,
		0x00600000000059fcu, 0x00380014000c01fau, 0x0000000e0000020fu,
		0x00380000000c01fbu, 0x00380014000c01fau, 0x00a00000000c82afu,
		0x00a00000000c82b1u, 0x00a00000000c82b2u, 0x00a00000000c82b3u,
		0x00a00000000c82b0u, 0x0000000000000225u, 0x00a00000000c82aeu,
		0x00a00000000c82adu, 0x0060000000005a25u, 0x0060000000005a25u,
		0x0060000000005a25u, 0x0060000000005a25u, 0x00b0000000008a25u,
		0x00b0000000008a25u, 0x00b0000000008a25u, 0x00a80000000c8a25u,
		0x0000000000000225u, 0x00b80000000c9225u, 0x0060000000005a25u,
		0x00c00000000c983bu, 0x00c800140050983du, 0x00d00000004c9838u,
		0x00d00000004c983au, 0x00b80000000c9225u, 0x0060000000005a25u,
		0x00c00000000c983eu, 0x00c800140050983du, 0x00c00000000c983cu,
		0x00d00000004c9839u, 0x00a00000000c8074u, 0x00380000000c0225u,
		0x0060000000005a25u, 0x00380000000c0225u, 0x0000000000000225u,
		0x0000000000000225u, 0x0060000000005a25u, 0x00d8000000545af8u,
		0x0060000000005a25u, 0x0060000000005a25u, 0x0060000000005a25u,
		0x0060000000005a25u, 0x0060000000005a25u, 0x0060000000005a25u,
		0x0060000000005a25u, 0x00d80000005458e9u, 0x00d80000005458e8u,
		0x0060000000005a25u, 0x0060000000005a25u, 0x0060000000005a25u,
		0x0060000000005a25u, 0x00e0000000585af9u, 0x00e80000005c595cu,
		0x00f0000000605a25u, 0x00f0000000605a25u, 0x00f0000000605a25u,
		0x0000000000000225u, 0x0001000200000219u, 0x000100020000021au,
		0x0001000200000219u, 0x000100020000021au, 0x00000000000001f0u,
		0x00000014000001efu, 0x00000000000001f0u, 0x00000014000001efu,
		0x00000000000000c6u, 0x00000014000000c5u, 0x0000000e000000cdu,
		0x0000000e000000ccu, 0x00380000000c0205u, 0x00380014000c0204u,
		0x00380000000c0208u, 0x00380000000c0207u, 0x00000000000000d3u,
		0x00000014000000d1u, 0x0000000e000000d5u, 0x0000000e000000d4u,
		0x00000000000000c9u, 0x00000014000000c3u, 0x0000000e000000cfu,
		0x0000000e000000cau, 0x0000000000000397u, 0x0000001400000396u,
		0x00000000000000acu, 0x00000014000000abu, 0x0028000000142f98u,
		0x0028000000142afau, 0x0028000000142af0u, 0x0028000000142af4u,
		0x0028000000142b5au, 0x0028000000142b5bu, 0x0028000000142952u,
		0x000000010000007fu, 0x0060000000005a00u, 0x00600014000059ffu,
		0x0000000000000342u, 0x0000001400000341u, 0x0000000e00000344u,
		0x0000000e00000343u, 0x0000000000000308u, 0x0000000e00000309u,
		0x00000000000002ebu, 0x0000000e000002ecu, 0x0000000000000024u,
		0x0000001400000023u, 0x0000000000000022u, 0x0000001400000021u,
		0x0000000000000229u, 0x0000001400000228u, 0x00000000000007aeu,
		0x00000014000007adu, 0x000000000000000bu, 0x000000140000000au,
		0x0000000e0000000du, 0x0000000e0000000cu, 0x000000000000021eu,
		0x000000140000021du, 0x0000000e00000220u, 0x0000000e0000021fu,
		0x00000000000000c8u, 0x00000014000000c4u, 0x0000000e000000ceu,
		0x0000000e000000cbu, 0x00000000000000c1u, 0x00000014000000c7u,
		0x0000000e000000d2u, 0x0000000000000354u, 0x0000001400000353u,
		0x0000000e00000356u, 0x0000000e00000355u, 0x00000000000001e8u,
		0x00000014000001e7u, 0x0000000e000001eau, 0x0000000e000001e9u,
		0x00000000000000ddu, 0x00000014000000dcu, 0x0000000e000000dfu,
		0x0000000e000000deu, 0x00000000000001e2u, 0x00000014000001e1u,
		0x0000000e000001e4u, 0x0000000e000001e3u, 0x00000000000002dbu,
		0x00000014000002dbu, 0x00000000000002deu, 0x00000014000002deu,
		0x00000000000002dcu, 0x00000014000002dcu, 0x0000000000000232u,
		0x0000001400000232u, 0x0000000000000250u, 0x0000001400000250u,
		0x0000000000000253u, 0x0000001400000253u, 0x0000000000000251u,
		0x0000001400000251u, 0x0000000000000234u, 0x0000001400000234u,
		0x00000000000002d7u, 0x00000014000002d7u, 0x00000000000002dau,
		0x00000014000002dau, 0x00000000000002d8u, 0x00000014000002d8u,
		0x0000000000000231u, 0x0000001400000231u, 0x00000014000002ddu,
		0x00000014000002d9u, 0x00000000000001f2u, 0x00000014000001f2u,
		0x0020000000102209u, 0x0020001400102209u, 0x0000000000000209u,
		0x00000014000001f7u, 0x0000000e000001f8u, 0x00000000000002bdu,
		0x00000014000002bau, 0x0000000e000002bbu, 0x0000000e000002bcu,
		0x0060000000005acbu, 0x0060000000005ac7u, 0x0060000000005ac4u,
		0x0060001400005acbu, 0x0060001400005ac7u, 0x0060001400005ac4u,
		0x0060000000005ac8u, 0x0060000000005ac6u, 0x0060000000005ac1u,
		0x0060001400005ac8u, 0x0060001400005ac6u, 0x0060001400005ac1u,
		0x0060000000005acau, 0x0060000000005ac3u, 0x0060001400005acau,
		0x0060001400005ac9u, 0x0060001400005ac3u, 0x0060001400005ac2u,
		0x0000000000000248u, 0x0000001400000248u, 0x000000000000024bu,
		0x000000140000024bu, 0x0000000000000249u, 0x0000001400000249u,
		0x00000000000000e2u, 0x00000002000005b2u, 0x00600014000058f0u,
		0x0060000000005966u, 0x00000002000005bdu, 0x00600014000058f0u,
		0x0060000000005966u, 0x0000001400000156u, 0x0000000e00000157u,
		0x000000140000015au, 0x0000000e0000015bu, 0x00000000000001f2u,
		0x00000014000001f2u, 0x0000000e00000209u, 0x0020000000102209u,
		0x0020001400102209u, 0x0000000000000209u, 0x00000014000001f7u,
		0x0000000e000001f8u, 0x0028400d0014297bu, 0x000000010000031au,
		0x00000006000002dfu, 0x00000006000002a2u, 0x00000000000000adu,
		0x0000000000000047u, 0x0000000000000335u, 0x0000000000000335u,
		0x00f80000006459edu, 0x0060000000005fbdu, 0x0060000000005fbeu,
		0x0060000000005fbfu, 0x0060000000005fa7u, 0x0060000000005fa4u,
		0x0060000000005fa6u, 0x0060000000005fa5u, 0x0060000000005fa8u,
		0x00000006000002dfu, 0x00000006000002a2u, 0x0000000000000307u,
		0x000000000000004au, 0x0000000000000338u, 0x0000000000000338u,
		0x00380000000c014du, 0x00380000000c014bu, 0x00380000000c01c2u,
		0x00380000000c034au, 0x01000000000c2fb4u, 0x01000000000c2fb0u,
		0x01000000000c2fb8u, 0x00380000000c0075u, 0x00620000000059c8u,
		0x00620000000059e6u, 0x0062000000005b2bu, 0x00380014000c007cu,
		0x00380014000c0076u, 0x0060000000005b93u, 0x00000000000002d6u,
		0x00380000000c0079u, 0x0090000000105aeeu, 0x0090000000105aefu,
		0x0090000000105f96u, 0x0090000000105f97u, 0x0060000000005961u,
		0x0060000000005b9du, 0x0060000000005b9eu, 0x01080000000c214eu,
		0x01080000000c214cu, 0x01100000000c4fb5u, 0x01100000000c4fb1u,
		0x01100000000c4fb9u, 0x0090000000105962u, 0x000000000000015eu,
		0x00000000000000a7u, 0x00000000000000a7u, 0x00380000000c01dau,
		0x0000000000000049u, 0x00380000000c01c9u, 0x00380000000c01cbu,
		0x0000000000000218u, 0x0000000000000218u, 0x011800000068d2a7u,
		0x0000000000000399u, 0x0000000000000047u, 0x000000000000004au,
		0x0000000000000049u, 0x0000000000000048u, 0x0000000000000048u,
		0x0000000000000040u, 0x011800000068d394u, 0x0000000000000041u,
		0x011800000068d1deu, 0x0000000000000214u, 0x0000000000000214u,
		0x00000000000007a1u, 0x00000000000007a1u, 0x000000000000009eu,
		0x000000140000009du, 0x0000000e000000a4u, 0x0000000e000000a2u,
		0x00380000000c0203u, 0x000000000000027eu, 0x000000140000027eu,
		0x0060000000005a5du, 0x0060001400005a5du, 0x000000000000033bu,
		0x000000140000033au, 0x00380010000c00a9u, 0x01000000000c2fb2u,
		0x01000000000c2fb6u, 0x01000000000c2fbau, 0x00380000000c05b0u,
		0x00380000000c05b1u, 0x0060000000005af6u, 0x0060000000005af7u,
		0x00380014000c0577u, 0x0038000e000c05bfu, 0x0090000600105b18u,
		0x0060000600005af2u, 0x01080010000c20a8u, 0x01100000000c4fb3u,
		0x01100000000c4fb7u, 0x01100000000c4fbbu, 0x0000000000000046u,
		0x000000140000000eu, 0x0000000e0000000fu, 0x00000000000002cbu,
		0x00000014000002cbu, 0x00000000000002c8u, 0x00000014000002c8u,
		0x00000000000002cau, 0x00000014000002cau, 0x0000000000000237u,
		0x0000001400000237u, 0x00000000000002a0u, 0x00000014000002a0u,
		0x0000001400000209u, 0x0060000e00005a0au, 0x0060000e000059f6u,
		0x0060000000005a8du, 0x0060001400005a8du, 0x00000000000002d1u,
		0x00000014000002d1u, 0x00000000000002d2u, 0x00000014000002d2u,
		0x000000000000028au, 0x000000140000028au, 0x000000000000023eu,
		0x000000140000023eu, 0x000000000000023au, 0x000000140000023au,
		0x000000000000023bu, 0x000000140000023bu, 0x0000000000000284u,
		0x0000001400000284u, 0x000000000000023fu, 0x000000140000023fu,
		0x0000000000000241u, 0x0000001400000241u, 0x00000000000002c7u,
		0x00000014000002c7u, 0x00000000000002c6u, 0x00000014000002c6u,
		0x0000000000000243u, 0x0000001400000243u, 0x000000000000029du,
		0x000000140000029du, 0x000000000000029eu, 0x000000140000029eu,
		0x00000014000000d0u, 0x0000000e000000c0u, 0x0000000e000000c2u,
		0x00380000000c0206u, 0x00380014000c0201u, 0x00000000000002cfu,
		0x00000014000002cfu, 0x00000000000002d0u, 0x00000014000002d0u,
		0x0000000000000289u, 0x0000001400000289u, 0x00000000000002acu,
		0x00000014000002acu, 0x0000000000000238u, 0x0000001400000238u,
		0x0000000000000239u, 0x0000001400000239u, 0x0000000000000283u,
		0x0000001400000283u, 0x00000000000002e9u, 0x00000014000002e9u,
		0x0038000e000c01c1u, 0x00000000000002c4u, 0x00000014000002c4u,
		0x00000000000002c1u, 0x00000014000002c1u, 0x00000000000002c3u,
		0x00000014000002c3u, 0x00000000000002a1u, 0x00000014000002a1u,
		0x0000000000000280u, 0x0000001400000280u, 0x00000000000002b8u,
		0x00000014000002b8u, 0x00600000000059e0u, 0x00600014000059dfu,
		0x00000000000002ccu, 0x00000014000002ccu, 0x00000000000002d3u,
		0x00000014000002d3u, 0x00000000000002cdu, 0x00000014000002cdu,
		0x00000000000002ceu, 0x00000014000002ceu, 0x0000000000000235u,
		0x0000001400000235u, 0x000000000000023cu, 0x000000140000023cu,
		0x0000000000000236u, 0x0000001400000236u, 0x01200000006cdb98u,
		0x012800000070e398u, 0x00000000000002b9u, 0x00000014000002b9u,
		0x0000000000000274u, 0x0000001400000274u, 0x0000000000000272u,
		0x0000001400000272u, 0x0000000000000273u, 0x0000001400000273u,
		0x000000000000027fu, 0x000000140000027fu, 0x0000000000000278u,
		0x0000001400000278u, 0x0000000000000276u, 0x0000001400000276u,
		0x0000000000000277u, 0x0000001400000277u, 0x00000000000002beu,
		0x00000014000002beu, 0x00000000000002c0u, 0x00000014000002c0u,
		0x00000000000002bfu, 0x00000014000002bfu, 0x000000000000029bu,
		0x000000140000029bu, 0x0000001400000244u, 0x0000001400000032u,
		0x0000001400000031u, 0x00000014000002d5u, 0x000000000000022eu,
		0x000000140000022eu, 0x0000000000000230u, 0x0000001400000230u,
		0x000000000000022fu, 0x000000140000022fu, 0x0000001400000290u,
		0x000000140000028eu, 0x000000140000028fu, 0x0000001400000292u,
		0x0000001400000293u, 0x0000001400000291u, 0x000000140000029au,
		0x000000140000024au, 0x00380014000c0202u, 0x0000001400000233u,
		0x0000001400000296u, 0x0000001400000294u, 0x0000001400000295u,
		0x0000001400000298u, 0x0000001400000299u, 0x0000001400000297u,
		0x0000001400000252u, 0x0000001400000287u, 0x0000001400000288u,
		0x000000140000028cu, 0x000000140000028bu, 0x0000001400000281u,
		0x0000001400000282u, 0x0000001400000286u, 0x0000001400000285u,
		0x000000140000029fu, 0x0000001400000275u, 0x00380004000c016du,
		0x00380004000c0172u, 0x00380004000c0171u, 0x01080000000c220bu,
		0x01080000000c220bu, 0x000000000000032fu, 0x000000000000032du,
		0x000000000000032eu, 0x0000000000000333u, 0x0000000000000331u,
		0x0000000000000332u, 0x0000000000000155u, 0x00380000000c001bu,
		0x00380000000c0015u, 0x00380000000c001cu, 0x00380000000c0016u,
		0x000000140000001du, 0x0000001400000017u, 0x00380000000c0018u,
		0x00600000000059d1u, 0x000000140000001au, 0x00380000000c0012u,
		0x0000001400000011u, 0x00380000000c0019u, 0x0000001400000014u,
		0x00380000000c0013u, 0x00380000000c01f1u, 0x00000000000000afu,
		0x00380000000c01f1u, 0x00000000000000afu, 0x00380000000c079eu,
		0x01080000000c279fu, 0x00380000000c079cu, 0x0000001000000008u,
		0x0000001000000010u, 0x01080000000c279du, 0x00180000000c09f4u,
		0x01080000000c21f4u, 0x00380000000c00ebu, 0x0090000600105ba4u,
		0x00380000000c00eau, 0x0090000600105ba3u, 0x00380000000c01f5u,
		0x00600000000058e6u, 0x00600000000058e7u, 0x00380000000c0003u,
		0x00380000000c0005u, 0x00380000000c0027u, 0x00380000000c0025u,
		0x0000001400000304u, 0x0000001400000303u, 0x0000001400000306u,
		0x0000001400000305u, 0x0000001400000030u, 0x000000140000002fu,
		0x0000001400000245u, 0x000000000000023du, 0x000000140000023du,
		0x000000140000025au, 0x000000140000025eu, 0x000000140000025bu,
		0x002000140010225cu, 0x00000014000000efu, 0x000000140000027bu,
		0x0000001400000165u, 0x000000140000027cu, 0x002000140010227du,
		0x00000014000000e1u, 0x00000014000000e0u, 0x000000140000021bu,
		0x0000001400000247u, 0x000000100000024eu, 0x002000100010224fu,
		0x000000100000024cu, 0x002000100010224du, 0x0000001000000256u,
		0x0000001000000254u, 0x0020001000102255u, 0x0000000000000330u,
		0x0000000000000154u, 0x0000000000000153u, 0x000000140000001eu,
		0x0060000000005959u, 0x000000000000027au, 0x0000000000000279u,
		0x0000000000000260u, 0x000000000000025fu, 0x0000000000000269u,
		0x000000000000026au, 0x0000000000000264u, 0x0000000000000267u,
		0x000000000000026bu, 0x000000000000026fu, 0x0000000000000270u,
		0x0000000000000262u, 0x0000000000000265u, 0x0000000000000266u,
		0x000000000000026cu, 0x000000000000026eu, 0x0000000000000271u,
		0x0000000000000261u, 0x0000000000000263u, 0x0000000000000268u,
		0x000000000000026du, 0x000000000000029cu, 0x00000000000002d4u,
		0x0000000000000242u, 0x00000000000005adu, 0x00000000000005acu,
		0x00380000000c05abu, 0x0060000000005dabu, 0x00380000000c05a7u,
		0x0060000000005da7u, 0x00000000000005adu, 0x00000000000005acu,
		0x00380000000c05abu, 0x0060000000005dabu, 0x00380000000c05a7u,
		0x0060000000005da7u, 0x00a00000000c859bu, 0x0130000000405d96u,
		0x00a00000000c859au, 0x00000000000005aau, 0x000000000000058du,
		0x00a00000000c859bu, 0x00a00000000c859au, 0x000000000000078fu,
		0x000000000000078eu, 0x000000000000078du, 0x000000000000078cu,
		0x00a00000000c8598u, 0x0130000000405d99u, 0x00a00000000c8597u,
		0x00000000000005a9u, 0x00a00000000c8598u, 0x00a00000000c8597u,
		0x000000000000058bu, 0x000000000000058au, 0x000000000000058bu,
		0x000000000000058au, 0x000000000000045au, 0x0000000000000458u,
		0x00380000000c05a1u, 0x00380000000c05a0u, 0x0000000000000481u,
		0x000000000000047bu, 0x000000000000045du, 0x0000000000000451u,
		0x0000000000000787u, 0x0000000000000785u, 0x00000000000003e1u,
		0x00000000000003dfu, 0x0138000000445997u, 0x0138000000445990u,
		0x0138000000445996u, 0x0138000000445991u, 0x0138000000445995u,
		0x0138000000445992u, 0x0138000000445994u, 0x0138000000445993u,
		0x013000000040599fu, 0x013000000040599cu, 0x013000000040599eu,
		0x013000000040599du, 0x01380000004459a7u, 0x01380000004459a0u,
		0x01380000004459a2u, 0x01380000004459a1u, 0x01380000004459bau,
		0x01380000004459b7u, 0x01380000004459b9u, 0x01380000004459b8u,
		0x01380000004459beu, 0x01380000004459bbu, 0x01380000004459bdu,
		0x01380000004459bcu, 0x013800000044598fu, 0x013800000044598cu,
		0x013800000044598eu, 0x013800000044598du, 0x01380000004459b6u,
		0x01380000004459b4u, 0x01380000004459b5u, 0x0060000000005d9du,
		0x0060000000005d9cu, 0x0000000000000777u, 0x0000000000000775u,
		0x000000000000077au, 0x0000000000000778u, 0x0000000000000750u,
		0x0000000000000752u, 0x0000000000000731u, 0x0000000000000733u,
		0x00000000000003bdu, 0x00000000000003bcu, 0x00000000000003bbu,
		0x00000000000003bau, 0x00000000000005c1u, 0x00000000000005c0u,
		0x0000000000000791u, 0x0000000000000790u, 0x00000000000003acu,
		0x00000000000003aau, 0x00000000000003afu, 0x00000000000003adu,
		0x00000000000005b9u, 0x00000000000005b7u, 0x00000000000005bcu,
		0x00000000000005bau, 0x0000000000000445u, 0x0000000000000428u,
		0x000000000000045bu, 0x0000000000000452u, 0x0000000000000419u,
		0x0000000000000440u, 0x0000000000000471u, 0x000000000000077fu,
		0x000000000000077du, 0x0000000000000782u, 0x0000000000000780u,
		0x0000000000000583u, 0x0000000000000581u, 0x0000000000000586u,
		0x0000000000000584u, 0x0000000000000494u, 0x0000000000000492u,
		0x0000000000000497u, 0x0000000000000495u, 0x0000000000000572u,
		0x0000000000000570u, 0x0000000000000575u, 0x0000000000000573u,
		0x000000000000071cu, 0x000000000000071fu, 0x000000000000071du,
		0x00000000000005cbu, 0x00000000000005f8u, 0x00000000000005fbu,
		0x00000000000005f9u, 0x00000000000005cdu, 0x0000000000000718u,
		0x000000000000071bu, 0x0000000000000719u, 0x00000000000005cau,
		0x000000000000071eu, 0x000000000000071au, 0x014000000040858cu,
		0x01480000005cbda2u, 0x000000000000058eu, 0x0000000000000591u,
		0x00000000000006ebu, 0x00000000000006ecu, 0x00000000000006edu,
		0x0060000000005f04u, 0x0060000000005efdu, 0x0060000000005ef7u,
		0x0060000000005efeu, 0x0060000000005ef8u, 0x0060000000005ef1u,
		0x0060000000005f00u, 0x0060000000005effu, 0x0060000000005ef3u,
		0x0060000000005ef2u, 0x00000000000005f0u, 0x00000000000005f3u,
		0x00000000000005f1u, 0x0140000000408793u, 0x0150000000448f92u,
		0x000000000000055bu, 0x000000000000055cu, 0x000000000000055du,
		0x000000000000055eu, 0x014000000040858cu, 0x01400000004085a2u,
		0x01480000005cbda2u, 0x000000000000058eu, 0x0000000000000591u,
		0x014000000040819bu, 0x0140000000408198u, 0x014000000040819au,
		0x0140000000408199u, 0x00a00000000c819bu, 0x00a00000000c8198u,
		0x00a00000000c819au, 0x00a00000000c8199u, 0x013000000040599bu,
		0x0130000000405998u, 0x0130000000405999u, 0x00e80000005c599au,
		0x013000000040599bu, 0x0130000000405998u, 0x0130000000405999u,
		0x00e80000005c599au, 0x01300000004059a6u, 0x01300000004059a3u,
		0x01300000004059a5u, 0x01300000004059a4u, 0x01300000004059b3u,
		0x01300000004059b0u, 0x01300000004059b2u, 0x01300000004059b1u,
		0x00a00000000c856bu, 0x00a00000000c877bu, 0x00000000000003dau,
		0x00000000000003d8u, 0x00000000000003ddu, 0x00000000000003dbu,
		0x0140000000408661u, 0x0130000000405e42u, 0x000000000000076eu,
		0x000000000000076du, 0x00000000000003b0u, 0x00000000000003b1u,
		0x0000000000000704u, 0x00000000000006feu, 0x0000000000000700u,
		0x00000000000005d0u, 0x00000000000006b9u, 0x01400000004085a2u,
		0x0060000000005e93u, 0x000000000000070au, 0x000000000000070bu,
		0x0000000000000686u, 0x00000000000005d7u, 0x00000000000005d3u,
		0x00000000000005d4u, 0x000000000000067eu, 0x00000000000005d9u,
		0x00000000000005ddu, 0x00000000000006fdu, 0x00000000000006f8u,
		0x00000000000005deu, 0x00000000000006b5u, 0x00000000000006b6u,
		0x0000000000000461u, 0x0000000000000417u, 0x0000000000000426u,
		0x00380000000c059eu, 0x0000000000000708u, 0x0000000000000709u,
		0x0000000000000685u, 0x00000000000006c0u, 0x00000000000005d1u,
		0x00000000000005d2u, 0x000000000000067du, 0x0000000000000720u,
		0x00380000000c056au, 0x00000000000006f7u, 0x00000000000006f1u,
		0x00000000000006f3u, 0x00000000000006bbu, 0x0000000000000677u,
		0x00000000000006d0u, 0x0130000000405d6cu, 0x0000000000000705u,
		0x000000000000070cu, 0x0000000000000706u, 0x0000000000000707u,
		0x00000000000005ceu, 0x00000000000005d5u, 0x00000000000005cfu,
		0x00000000000006e9u, 0x0000000000000654u, 0x000000000000064bu,
		0x000000000000064du, 0x0000000000000676u, 0x000000000000065cu,
		0x0000000000000659u, 0x000000000000065bu, 0x00000000000006eeu,
		0x00000000000006f0u, 0x00000000000006efu, 0x00000000000006b4u,
		0x0000000000000630u, 0x000000000000062fu, 0x0000000000000784u,
		0x0000000000000783u, 0x0000000000000435u, 0x0150000000448e32u,
		0x000000000000070fu, 0x00000000000003d6u, 0x0150000000448bd5u,
		0x00a80000000c8bc9u, 0x00000000000005c6u, 0x00000000000005c9u,
		0x00000000000005c7u, 0x00000000000006a1u, 0x000000000000069fu,
		0x00000000000006a0u, 0x00000000000006a3u, 0x00000000000006a4u,
		0x00000000000006a2u, 0x00000000000006b3u, 0x00000000000005f2u,
		0x00380000000c059fu, 0x00000000000005ccu, 0x00380000000c056eu,
		0x00380000000c056du, 0x00380000000c056eu, 0x00380000000c056du,
		0x00000000000006afu, 0x00000000000006adu, 0x00000000000006aeu,
		0x00000000000006b1u, 0x00000000000006b2u, 0x00000000000006b0u,
		0x0150000000448e26u, 0x00000000000005fau, 0x0000000000000682u,
		0x0000000000000683u, 0x0000000000000689u, 0x0000000000000687u,
		0x000000000000067au, 0x000000000000067bu, 0x0000000000000681u,
		0x000000000000067fu, 0x00000000000006b7u, 0x0140000000408657u,
		0x0000000000000701u, 0x0000000000000702u, 0x00000000000006fau,
		0x00000000000006f4u, 0x00000000000006f5u, 0x01580000000cb9c4u,
		0x00e80000005c5b7au, 0x01580000000cbb50u, 0x00e80000005c5b7cu,
		0x00e80000005c5842u, 0x01580000000cbb76u, 0x01580000000cbb75u,
		0x01580000000cbb77u, 0x01580000000cbb7bu, 0x01580000000cbb74u,
		0x0000000000000619u, 0x0000000000000617u, 0x0000000000000615u,
		0x0000000000000613u, 0x000000000000061au, 0x0000000000000618u,
		0x0000000000000616u, 0x0000000000000614u, 0x000000000000061bu,
		0x000000000000061cu, 0x00000000000005e7u, 0x00000000000005eau,
		0x00a80000000c8bcfu, 0x00e80000005c5b68u, 0x00e80000005c5b6fu,
		0x00e80000005c5b6eu, 0x00e80000005c5b6du, 0x00e80000005c5b6cu,
		0x00e80000005c5b6bu, 0x00e80000005c5b61u, 0x00e80000005c5b60u,
		0x0000000000000425u, 0x00000000000005e6u, 0x00000000000005ebu,
		0x00380000000c0678u, 0x00380000000c0679u, 0x00380000000c0678u,
		0x00380000000c0679u, 0x01608000000c7e44u, 0x01608000000c7e45u,
		0x01608000000c7e46u, 0x01608000000c7e47u, 0x01608000000c7d3fu,
		0x01608000000c7d3eu, 0x01608000000c7d49u, 0x01608000000c7d48u,
		0x00000000000004d2u, 0x00000000000004d0u, 0x00000000000004f2u,
		0x00000000000004f0u, 0x00000000000004b8u, 0x00000000000004b6u,
		0x00000000000004bbu, 0x00000000000004b9u, 0x00000000000004deu,
		0x00000000000004dcu, 0x00000000000004e1u, 0x00000000000004dfu,
		0x0000000000000504u, 0x0000000000000502u, 0x0000000000000507u,
		0x0000000000000505u, 0x000000000000051du, 0x000000000000051bu,
		0x0000000000000520u, 0x000000000000051eu, 0x00000000000004d5u,
		0x00000000000004d3u, 0x00000000000004f5u, 0x00000000000004f3u,
		0x00000000000004bfu, 0x00000000000004bdu, 0x00000000000004c2u,
		0x00000000000004c0u, 0x00000000000004e5u, 0x00000000000004e3u,
		0x00000000000004e8u, 0x00000000000004e6u, 0x000000000000050bu,
		0x0000000000000509u, 0x000000000000050eu, 0x000000000000050cu,
		0x0000000000000524u, 0x0000000000000522u, 0x0000000000000527u,
		0x0000000000000525u, 0x00380000000c0424u, 0x00380000000c0422u,
		0x00380000000c0421u, 0x00380000000c0423u, 0x00380000000c03bfu,
		0x00380000000c03beu, 0x0000000000000675u, 0x0000000000000674u,
		0x00000000000004d8u, 0x00000000000004d6u, 0x00000000000004f8u,
		0x00000000000004f6u, 0x00000000000004c6u, 0x00000000000004c4u,
		0x00000000000004c9u, 0x00000000000004c7u, 0x00000000000004ecu,
		0x00000000000004eau, 0x00000000000004efu, 0x00000000000004edu,
		0x0000000000000512u, 0x0000000000000510u, 0x0000000000000515u,
		0x0000000000000513u, 0x000000000000052bu, 0x0000000000000529u,
		0x000000000000052eu, 0x000000000000052cu, 0x0138000000445f68u,
		0x0138000000445f66u, 0x0138000000445f67u, 0x000000000000055au,
		0x0000000000000621u, 0x000000000000061fu, 0x000000000000061du,
		0x0000000000000622u, 0x0000000000000620u, 0x000000000000061eu,
		0x014000000040876fu, 0x0140000000408770u, 0x0000000000000772u,
		0x0000000000000773u, 0x01400000004083b6u, 0x00000000000003b4u,
		0x00000000000003b5u, 0x00000000000003b2u, 0x00000000000003b3u,
		0x01580000000cb89cu, 0x01580000000cb898u, 0x01580000000cb891u,
		0x01580000000cb895u, 0x01580000000cb8aau, 0x01580000000cb89bu,
		0x01580000000cb890u, 0x01580000000cb894u, 0x01580000000cb8a6u,
		0x01580000000cb89au, 0x01580000000cb89fu, 0x01580000000cb899u,
		0x01580000000cb893u, 0x01580000000cb897u, 0x01580000000cb892u,
		0x01580000000cb896u, 0x0140000000408020u, 0x0140000000408037u,
		0x0140000000408036u, 0x0140000000408034u, 0x014000000040804bu,
		0x0140000000408259u, 0x0140000000408258u, 0x0140000000408221u,
		0x0140000000408028u, 0x0140000000408336u, 0x014000000040830eu,
		0x0140000000408339u, 0x0150000000448e33u, 0x0150000000448e31u,
		0x00000000000005dfu, 0x0000000000000630u, 0x000000000000062fu,
		0x0150000000448e23u, 0x0000000000000743u, 0x0000000000000742u,
		0x0000000000000745u, 0x0000000000000744u, 0x00000000000003c4u,
		0x00000000000003c3u, 0x00000000000005e5u, 0x00000000000005d6u,
		0x014000000040863fu, 0x0140000000408642u, 0x0140000000408640u,
		0x01480000005cbe41u, 0x01400000004084acu, 0x0150000000448d5fu,
		0x0150000000448ca2u, 0x0000000000000446u, 0x014000000040865eu,
		0x0140000000408569u, 0x014000000040865fu, 0x01480000005cbe60u,
		0x01300000004059acu, 0x01300000004059afu, 0x01300000004059adu,
		0x01300000004059aeu, 0x01300000004059a8u, 0x01300000004059abu,
		0x01300000004059a9u, 0x01300000004059aau, 0x0150000000448d64u,
		0x0150000000448ca7u, 0x000000000000049bu, 0x0140000000408499u,
		0x00000000000005afu, 0x00000000000005ecu, 0x0150000000448e24u,
		0x000400000000062eu, 0x000400000000062eu, 0x000400000000062du,
		0x000400000000062du, 0x00040000000003c6u, 0x00040000000003c5u,
		0x00040000000005e4u, 0x00040000000004dau, 0x00040000000004dau,
		0x00040000000004d9u, 0x00040000000004d9u, 0x00040000000004fau,
		0x00040000000004fau, 0x00040000000004f9u, 0x00040000000004f9u,
		0x01400000004085f6u, 0x01480000005cbdf7u, 0x01400000004085f4u,
		0x01480000005cbdf5u, 0x01400000004085feu, 0x01400000004085fcu,
		0x01480000005cbdfdu, 0x00040000000004cdu, 0x00040000000004cdu,
		0x00040000000004ccu, 0x00040000000004ccu, 0x00040000000004cfu,
		0x00040000000004cfu, 0x00040000000004ceu, 0x00040000000004ceu,
		0x00040000000004fcu, 0x00040000000004fcu, 0x00040000000004fbu,
		0x00040000000004fbu, 0x00040000000004feu, 0x00040000000004feu,
		0x00040000000004fdu, 0x00040000000004fdu, 0x0004000000000517u,
		0x0004000000000517u, 0x0004000000000516u, 0x0004000000000516u,
		0x0004000000000519u, 0x0004000000000519u, 0x0004000000000518u,
		0x0004000000000518u, 0x0004000000000530u, 0x0004000000000530u,
		0x000400000000052fu, 0x000400000000052fu, 0x0004000000000532u,
		0x0004000000000532u, 0x0004000000000531u, 0x0004000000000531u,
		0x0000000000000559u, 0x0000000000000558u, 0x0140000000408771u,
		0x01400000004083b7u, 0x0140000000408302u, 0x00e80000005c5b69u,
		0x00e80000005c5b71u, 0x00e80000005c5b70u, 0x00e80000005c5b6au,
		0x00e80000005c5f9au, 0x00e80000005c5af0u, 0x00e80000005c5ba4u,
		0x00e80000005c5ba3u, 0x016807200074edadu, 0x01701720000cf5abu,
		0x01780020007c5dabu, 0x016808200074edacu, 0x01701920000cf5a7u,
		0x01780020007c5da7u, 0x01800720007505adu, 0x01881720000d0dabu,
		0x01780020007c5dabu, 0x01800820007505acu, 0x01881920000d0da7u,
		0x01780020007c5da7u, 0x01901e20000d159bu, 0x0198002000885d96u,
		0x016807200074edaau, 0x01901920000d159au, 0x016814200074ed8du,
		0x01a01e20000d1d9bu, 0x01a01920000d1d9au, 0x01a803200095278fu,
		0x01a804200095278eu, 0x01a803200095278du, 0x01a804200095278cu,
		0x01901e20000d1598u, 0x0198002000885d99u, 0x016807200074eda9u,
		0x01901920000d1597u, 0x01a01e20000d1d98u, 0x01a01920000d1d97u,
		0x016807200074ed8bu, 0x016808200074ed8au, 0x018007200075058bu,
		0x018008200075058au, 0x01b01820009d345au, 0x01b01820009d3458u,
		0x01b80720000d45a1u, 0x01b80820000d45a0u, 0x01c0172000a94c81u,
		0x01c0192000a94c7bu, 0x01c0172000a94c5du, 0x01c0192000a94c51u,
		0x01c0172000a94f87u, 0x01c0172000a94f8au, 0x01c0192000a94f85u,
		0x01c0192000a94f88u, 0x01c0172000a94be1u, 0x01c0172000a94be6u,
		0x01c0192000a94bdfu, 0x01c0192000a94be4u, 0x01c8032000ad5f77u,
		0x01d0172000b0ff7au, 0x01c8042000ad5f75u, 0x01d0192000b0ff78u,
		0x01a80320009523bdu, 0x01a80420009523bcu, 0x01a80320009523bbu,
		0x01a80420009523bau, 0x01a80320009525c1u, 0x01a80420009525c0u,
		0x01a8032000952791u, 0x01a8042000952790u, 0x01d80320009123acu,
		0x01d0172000b0fbafu, 0x01d80420009123aau, 0x01d0192000b0fbadu,
		0x01d80320009125b9u, 0x01d0172000b0fdbcu, 0x01d80420009125b7u,
		0x01d0192000b0fdbau, 0x01c80c2000ad5c45u, 0x01d0172000b0fc5bu,
		0x01c8042000ad5c28u, 0x01d0192000b0fc52u, 0x01c8032000ad5c19u,
		0x01c8032000ad5c40u, 0x01c8032000ad5c71u, 0x01c8042000ad5c4du,
		0x01d803200091277fu, 0x01d0172000b0ff82u, 0x01d804200091277du,
		0x01d0192000b0ff80u, 0x01d8032000912583u, 0x01d0172000b0fd86u,
		0x01d8042000912581u, 0x01d0192000b0fd84u, 0x01d8032000912494u,
		0x01d0172000b0fc97u, 0x01d8042000912492u, 0x01d0192000b0fc95u,
		0x01d8032000912572u, 0x01d0172000b0fd75u, 0x01d8042000912570u,
		0x01d0192000b0fd73u, 0x01e0052000952f1cu, 0x01e0062000952f1fu,
		0x01a803200095271du, 0x01e0062000952dcbu, 0x01e8052000b56df8u,
		0x01e8062000b56dfbu, 0x01f0032000b575f9u, 0x01e0062000952dcdu,
		0x01e0052000952f18u, 0x01e0062000952f1bu, 0x01a8032000952719u,
		0x01a80320009525cau, 0x01a804200095271eu, 0x01a804200095271au,
		0x01f81720008d1d8cu, 0x0200192000bd7da2u, 0x016807200074ed8fu,
		0x016807200074ed93u, 0x016805200074ed95u, 0x016808200074ed90u,
		0x016808200074ed94u, 0x016806200074ed92u, 0x0208032000755eebu,
		0x016806200074eeecu, 0x016806200074eeedu, 0x01e0062000952f04u,
		0x01e0062000952efdu, 0x01e0062000952ef7u, 0x01a80320009526c8u,
		0x01a80320009526c4u, 0x01a80320009526feu, 0x01a80320009526f8u,
		0x01a80320009526f1u, 0x01a80420009526c9u, 0x01a80420009526c5u,
		0x01a80420009526f9u, 0x0210052000c186ffu, 0x0210052000c186f2u,
		0x01a8042000952700u, 0x01a80420009526f3u, 0x01e8052000b56df0u,
		0x01e8062000b56df3u, 0x01f0032000b575f1u, 0x01c8032000ad5c77u,
		0x01c80c2000ad5c79u, 0x01c0172000a94c83u, 0x01c0192000a94c7du,
		0x01c8042000ad5c65u, 0x01c8042000ad5c67u, 0x01c8032000ad5c49u,
		0x01c80c2000ad5c4au, 0x01c0172000a94c5eu, 0x01c0192000a94c53u,
		0x01c8042000ad5c2au, 0x01c8042000ad5c2bu, 0x01c80c2000ad5c75u,
		0x01c80c2000ad5c85u, 0x01c8032000ad5c87u, 0x01c8042000ad5c63u,
		0x01c8042000ad5c88u, 0x01c8042000ad5c8au, 0x01c80c2000ad5c48u,
		0x01b01820009d348du, 0x01b01820009d348bu, 0x01c8042000ad5c29u,
		0x01f81720008d1d8cu, 0x01f81720008d1d8cu, 0x0200192000bd7da2u,
		0x01f81920008d1da2u, 0x018007200075058fu, 0x0180072000750593u,
		0x0180052000750595u, 0x0180082000750590u, 0x0180082000750594u,
		0x0180062000750592u, 0x0218004000c9899bu, 0x0218004000c98998u,
		0x0218004000c9899au, 0x0218004000c98999u, 0x02200040000d899bu,
		0x02200040000d8998u, 0x02200040000d899au, 0x02200040000d8999u,
		0x0228004000c8599bu, 0x0228004000c85998u, 0x0228004000c85999u,
		0x0228004000c8599au, 0x0228004000c8599bu, 0x0228004000c85998u,
		0x0228004000c85999u, 0x0228004000c8599au, 0x0230032000b973dau,
		0x0238172000d19bddu, 0x0230042000b973d8u, 0x0238192000d19bdbu,
		0x0240162000891661u, 0x02480020008c5e43u, 0x01a803200095276eu,
		0x01a804200095276du, 0x01e0112000952f04u, 0x01e0122000952efeu,
		0x01e0132000952f00u, 0x01a80420009525d0u, 0x01e0062000952eb9u,
		0x01f81720008d1d8cu, 0x01f81920008d1da2u, 0x01e0052000952f0au,
		0x01e0062000952f0bu, 0x01e0052000952e86u, 0x01a80320009525d8u,
		0x01a80420009525dcu, 0x01e0052000952dd3u, 0x01e0062000952dd4u,
		0x01e0052000952e7eu, 0x01a80320009525dau, 0x01a80420009525dbu,
		0x01e0052000952dddu, 0x01e0112000952efdu, 0x01e0122000952ef8u,
		0x01e0132000952ef9u, 0x01e0062000952ddeu, 0x01e0062000952eb5u,
		0x01e0062000952eb6u, 0x01c80c2000ad5c17u, 0x01c8042000ad5c61u,
		0x01c8042000ad5c4bu, 0x01c8042000ad5c26u, 0x01b80720000d459eu,
		0x01e0052000952f08u, 0x01e0062000952f09u, 0x01e0062000952e85u,
		0x01a80320009526c1u, 0x01a80420009526c2u, 0x01e0052000952dd1u,
		0x01e0062000952dd2u, 0x01e0062000952e7du, 0x01a8032000952721u,
		0x01a8042000952722u, 0x01e0112000952ef7u, 0x01e0122000952ef1u,
		0x01e0132000952ef3u, 0x01a80420009526bbu, 0x01e0062000952e77u,
		0x0210052000c186d0u, 0x01e0052000952f05u, 0x01e0062000952f0cu,
		0x01a8032000952706u, 0x01a8042000952707u, 0x01e0052000952dceu,
		0x01e0062000952dd5u, 0x01a80320009525cfu, 0x01e0052000952ee9u,
		0x01e0062000952e76u, 0x01e0062000952eb4u, 0x01a8032000952630u,
		0x01a804200095262fu, 0x01800e20007506aau, 0x01e0062000952f03u,
		0x01801b20007506a5u, 0x01e0062000952efcu, 0x01800120007506a7u,
		0x01e0062000952ef6u, 0x02500f2000acec35u, 0x01800f20007506a6u,
		0x01a80320009526cau, 0x01801c20007506a9u, 0x01a80420009526cbu,
		0x01a80320009526c6u, 0x01801020007506a8u, 0x01a80420009526c7u,
		0x01a8032000952632u, 0x01a8042000952631u, 0x016817200074ebd6u,
		0x01681e200074ebcau, 0x016819200074ebd5u, 0x02582020000cebcbu,
		0x02581f20000cebcdu, 0x02602220000dabccu, 0x02602120000dabceu,
		0x016805200074edc6u, 0x016806200074edc9u, 0x0208032000755dc7u,
		0x0208042000755dc8u, 0x01680e200074eea1u, 0x01800e200075069eu,
		0x01681b200074ee9fu, 0x01801b2000750698u, 0x016801200074eea0u,
		0x018001200075069au, 0x01680f200074eea3u, 0x01800f2000750699u,
		0x01681c200074eea4u, 0x01801c200075069cu, 0x016810200074eea2u,
		0x018010200075069bu, 0x01e8052000b56f10u, 0x01e8052000b56f14u,
		0x01e8062000b56f13u, 0x01e8062000b56f17u, 0x01f0032000b57711u,
		0x01f0032000b57715u, 0x01f0042000b57712u, 0x01f0042000b57716u,
		0x0268002000a05e8fu, 0x01a80420009526b3u, 0x0268002000a05e92u,
		0x0268002000a05e8bu, 0x01f0042000b575f2u, 0x0268002000a05eabu,
		0x01b80720000d459fu, 0x0268002000a05de8u, 0x01a80320009525ccu,
		0x01d8032000912756u, 0x01d8042000912754u, 0x01d0172000b0ff59u,
		0x01d0192000b0ff57u, 0x01680e200074eeafu, 0x01800e20007506acu,
		0x01681b200074eeadu, 0x01801b200075068du, 0x016801200074eeaeu,
		0x0180012000750695u, 0x01680f200074eeb1u, 0x01800f200075068eu,
		0x01681c200074eeb2u, 0x01801c2000750697u, 0x016810200074eeb0u,
		0x0180102000750696u, 0x01a8032000952626u, 0x01a8042000952633u,
		0x01f0042000b575fau, 0x01e0052000952e82u, 0x0268002000a05e90u,
		0x0268002000a05e91u, 0x01a8032000952683u, 0x0268002000a05e8cu,
		0x01a8042000952684u, 0x0268002000a05e94u, 0x01e0062000952e89u,
		0x0268002000a05de9u, 0x01a8032000952687u, 0x01a8042000952688u,
		0x01e0052000952e7au, 0x01a803200095267bu, 0x01a804200095267cu,
		0x01e0062000952e81u, 0x01a803200095267fu, 0x01a8042000952680u,
		0x01a80320009526b7u, 0x01a80420009526b8u, 0x01801b200075069du,
		0x01c8032000ad5d4du, 0x01c8042000ad5d4bu, 0x01d0172000b0fd50u,
		0x01d0192000b0fd4eu, 0x0208032000755e66u, 0x0208042000755e67u,
		0x01a8032000952701u, 0x01a8042000952702u, 0x01a80320009526fau,
		0x01a80420009526fbu, 0x01a80320009526f4u, 0x01a80420009526f5u,
		0x0270002000d85b7fu, 0x0270002000d85b7eu, 0x02200020000d89c4u,
		0x02200020000d8b50u, 0x02780020000dbb76u, 0x0280002000e05b79u,
		0x0280002000e05b62u, 0x02780020000dbb75u, 0x0280002000e05b79u,
		0x02200020000d8b77u, 0x02200020000d8b7bu, 0x02200020000d8b74u,
		0x0280002000e05b78u, 0x0208032000755f28u, 0x0208042000755f27u,
		0x02881720007cff2au, 0x02881920007cff29u, 0x0208032000755f47u,
		0x0208042000755f46u, 0x02881720007cff49u, 0x02881920007cff48u,
		0x01a8032000952619u, 0x01a8032000952617u, 0x01a8032000952615u,
		0x01a8032000952613u, 0x01a803200095261au, 0x01a8032000952618u,
		0x01a8032000952616u, 0x01a8032000952614u, 0x01a803200095249au,
		0x01a803200095261bu, 0x01a8032000952498u, 0x02901d20000dcdc4u,
		0x01a803200095261cu, 0x02901d20000dcdc5u, 0x016805200074eebcu,
		0x016806200074eebfu, 0x0208032000755ebdu, 0x0208042000755ebeu,
		0x016817200074ede7u, 0x01681e200074ebd0u, 0x016819200074edeau,
		0x02582020000cebd1u, 0x02581f20000cebd3u, 0x02602220000dabd2u,
		0x02602120000dabd4u, 0x0280002000e05b80u, 0x0280002000e05b81u,
		0x0280002000e05b85u, 0x0280002000e05b84u, 0x0280002000e05b83u,
		0x0280002000e05b82u, 0x016815200074ee3bu, 0x016816200074ee3eu,
		0x0180152000750607u, 0x018016200075060au, 0x01a80320009525e1u,
		0x01a80420009525e2u, 0x01a80320009523c2u, 0x01a80420009523c1u,
		0x01e0052000952de0u, 0x01e0062000952de3u, 0x01d80320009123f7u,
		0x0298032000c1d5c2u, 0x0298042000c1d5c3u, 0x0280002000e05b65u,
		0x0280002000e05b66u, 0x0280002000e05b64u, 0x0280002000e05b63u,
		0x01e0062000952edfu, 0x01a80320009526ddu, 0x01a80420009526deu,
		0x0208032000755c25u, 0x01a8032000952420u, 0x01e0062000952ee7u,
		0x01a80320009526e5u, 0x01a80420009526e6u, 0x01a802200095240fu,
		0x0208022000755c2du, 0x01a80220009523f1u, 0x01a802200095240au,
		0x0208022000755bf9u, 0x01a80220009523e8u, 0x01e0052000952e27u,
		0x01e0062000952e2cu, 0x01a8032000952628u, 0x01a804200095262bu,
		0x01a803200095262au, 0x01a8042000952629u, 0x016815200074ede6u,
		0x016816200074edebu, 0x02a0002000745de6u, 0x02a0002000745debu,
		0x02a0002000745de7u, 0x02a8002000ec5deau, 0x01e0052000952e34u,
		0x01e0062000952e39u, 0x01a8032000952635u, 0x01a8042000952638u,
		0x01a8032000952637u, 0x01a8042000952636u, 0x01a80420009526bau,
		0x016817200074eca1u, 0x016819200074eca0u, 0x016817200074ee3cu,
		0x016819200074ee3du, 0x01801720007503e3u, 0x01801920007503e2u,
		0x0180172000750608u, 0x0180192000750609u, 0x01e0052000952e25u,
		0x01e0062000952e3au, 0x01e8052000b56eeau, 0x02b09720000de644u,
		0x02b09920000de645u, 0x02b09720000de646u, 0x02b09920000de647u,
		0x02b09720000de53fu, 0x02b09920000de53eu, 0x02b09720000de549u,
		0x02b09920000de548u, 0x01d80320009124d2u, 0x01d80420009124d0u,
		0x01d80320009124f2u, 0x01d80420009124f0u, 0x01d80320009124b8u,
		0x01d80420009124b6u, 0x01d0172000b0fcbbu, 0x01d0192000b0fcb9u,
		0x01d80320009124deu, 0x02901d20000dcba5u, 0x01d80420009124dcu,
		0x01d0172000b0fce1u, 0x02b81d20000cfba6u, 0x01d0192000b0fcdfu,
		0x01d8032000912504u, 0x01d8042000912502u, 0x01d0172000b0fd07u,
		0x01d0192000b0fd05u, 0x01d803200091251du, 0x01d804200091251bu,
		0x01d0172000b0fd20u, 0x01d0192000b0fd1eu, 0x02b09720000de6d1u,
		0x02b09920000de6d2u, 0x02b09720000de6d3u, 0x02b09920000de6d4u,
		0x02b09720000de75bu, 0x02b09920000de75au, 0x02b09720000de765u,
		0x02b09920000de764u, 0x01d80320009124d5u, 0x01d80420009124d3u,
		0x01d80320009124f5u, 0x01d80420009124f3u, 0x01d80320009124bfu,
		0x01d80420009124bdu, 0x01d0172000b0fcc2u, 0x01d0192000b0fcc0u,
		0x01d80320009124e5u, 0x02901d20000dcba7u, 0x01d80420009124e3u,
		0x01d0172000b0fce8u, 0x02b81d20000cfba8u, 0x01d0192000b0fce6u,
		0x01d803200091250bu, 0x01d8042000912509u, 0x01d0172000b0fd0eu,
		0x01d0192000b0fd0cu, 0x01d8032000912524u, 0x01d8042000912522u,
		0x01d0172000b0fd27u, 0x01d0192000b0fd25u, 0x01a8042000952675u,
		0x01a8042000952674u, 0x01d80320009124d8u, 0x01d80420009124d6u,
		0x01d80320009124f8u, 0x01d80420009124f6u, 0x01d80320009124c6u,
		0x01d80420009124c4u, 0x01d0172000b0fcc9u, 0x01d0192000b0fcc7u,
		0x01d80320009124ecu, 0x01d80420009124eau, 0x01d0172000b0fcefu,
		0x01d0192000b0fcedu, 0x01d8032000912512u, 0x01d8042000912510u,
		0x01d0172000b0fd15u, 0x01d0192000b0fd13u, 0x01d803200091252bu,
		0x01d8042000912529u, 0x01d0172000b0fd2eu, 0x01d0192000b0fd2cu,
		0x0208032000755e11u, 0x0208042000755e12u, 0x02c09720000ded41u,
		0x02c09720000ded45u, 0x02c09720000def5du, 0x02c09720000def61u,
		0x02c09920000ded40u, 0x02c09920000ded44u, 0x02c09920000def5cu,
		0x02c09920000def60u, 0x02c09720000ded43u, 0x02c09720000ded47u,
		0x02c09720000def5fu, 0x02c09720000def63u, 0x02c09920000ded42u,
		0x02c09920000ded46u, 0x02c09920000def5eu, 0x02c09920000def62u,
		0x02c8032000adf49fu, 0x02c8042000adf49eu, 0x02c8032000adf72cu,
		0x02c8042000adf72bu, 0x01d0172000b0ff2eu, 0x01d0192000b0ff2du,
		0x02c8032000adf74bu, 0x02c8042000adf74au, 0x01d0172000b0ff4du,
		0x01d0192000b0ff4cu, 0x01e0052000952d5au, 0x01a8032000952621u,
		0x01a803200095261fu, 0x01a803200095261du, 0x01a8032000952622u,
		0x01a8032000952620u, 0x01a803200095261eu, 0x0210072000c18772u,
		0x0210072000c18773u, 0x0210092000c183b4u, 0x0210092000c183b5u,
		0x0210092000c183b2u, 0x0210092000c183b3u, 0x02d00040000df89cu,
		0x02d00040000df898u, 0x02d00040000df891u, 0x02d00040000df895u,
		0x02d00040000df8aau, 0x02d00040000df89bu, 0x02d00040000df890u,
		0x02d00040000df894u, 0x02d00040000df8a6u, 0x02d00040000df89au,
		0x02d00040000df89fu, 0x02d00040000df899u, 0x02d00040000df893u,
		0x02d00040000df897u, 0x02d00040000df892u, 0x02d00040000df896u,
		0x02d8004001060020u, 0x02d8004001060037u, 0x02d8004001060036u,
		0x02d8004001060034u, 0x02d800400106004bu, 0x02e000400109fa59u,
		0x02e000400109fa58u, 0x02e000400109fa21u, 0x02d8004001060028u,
		0x02e000400109fb36u, 0x02e000400109fb0eu, 0x02e000400109fb39u,
		0x0208042000755e33u, 0x0208042000755e31u, 0x01a80320009523b8u,
		0x01a80420009523b9u, 0x0208032000755e30u, 0x0208042000755e2fu,
		0x02e80020010c5b65u, 0x02e80020010c5b79u, 0x02e80020010c5b62u,
		0x02e80020010c5b63u, 0x02e80020010c5b79u, 0x01c8022000ad5f3du,
		0x01c8032000ad5f3eu, 0x0208022000755f3bu, 0x01c8042000ad5f3cu,
		0x01d0162000b0ff40u, 0x01d0172000b0ff41u, 0x01d0192000b0ff3fu,
		0x01e0082000952dd6u, 0x01f81520008d1e3fu, 0x01f81620008d1e42u,
		0x01f81720008d1e40u, 0x0200192000bd7e41u, 0x01f81720008d1cacu,
		0x01e0202000952d60u, 0x01e01f2000952d62u, 0x01802020007504a3u,
		0x01801f20007504a5u, 0x02f0222000e5cd61u, 0x02f0212000e5cd63u,
		0x02f8222000d624a4u, 0x02f8212000d624a6u, 0x03000f2000ad0446u,
		0x01f0032000b57601u, 0x01f0042000b57602u, 0x01f0032000b575efu,
		0x01f0042000b575ffu, 0x024015200089165eu, 0x0240172000891569u,
		0x024017200089165fu, 0x0308192001162e60u, 0x01a8032000952769u,
		0x01a804200095276au, 0x01a803200095270du, 0x01a804200095270eu,
		0x01c8022000ad5d53u, 0x01c8032000ad5d54u, 0x0208022000755d51u,
		0x01c8042000ad5d52u, 0x01d0162000b0fd56u, 0x01d0172000b0fd57u,
		0x01d0192000b0fd55u, 0x02e80020010c5b78u, 0x01e0202000952d65u,
		0x01e01f2000952d67u, 0x01802020007504a8u, 0x01801f20007504aau,
		0x02f0222000e5cd66u, 0x02f0212000e5cd68u, 0x02f8222000d624a9u,
		0x02f8212000d624abu, 0x016805200074ef8bu, 0x01e8052000b56e00u,
		0x01e8062000b56e03u, 0x01e8052000b56deeu, 0x01e8062000b56e04u,
		0x01e0062000952c90u, 0x01e0062000952dafu, 0x01a803200095276bu,
		0x01a804200095276cu, 0x0210082000c185ecu, 0x01d8032000912724u,
		0x01d8042000912723u, 0x01d0172000b0ff26u, 0x01d0192000b0ff25u,
		0x01d802200091257cu, 0x01d803200091257du, 0x01a802200095257au,
		0x01d804200091257bu, 0x01d0162000b0fd7fu, 0x01d0172000b0fd80u,
		0x01d0192000b0fd7eu, 0x01d80320009124b2u, 0x01d80420009124b1u,
		0x01d0172000b0fcb4u, 0x01d0192000b0fcb3u, 0x01c8022000ad5f36u,
		0x01c8032000ad5f37u, 0x0208022000755f34u, 0x01c8042000ad5f35u,
		0x01d0162000b0ff39u, 0x01d0172000b0ff3au, 0x01d0192000b0ff38u,
		0x0310022000823535u, 0x0310032000823536u, 0x0310022000823533u,
		0x0310042000823534u, 0x0318162000850d38u, 0x0318172000850d39u,
		0x0318192000850d37u, 0x01e0062000952ee0u, 0x01a80320009526dbu,
		0x01a80420009526dcu, 0x01e0062000952ee8u, 0x01a80320009526e3u,
		0x01a80420009526e4u, 0x02e80020010c5b64u, 0x02e80020010c5b66u,
		0x0280002000e05b8eu, 0x0280002000e05b86u, 0x0280002000e05b8du,
		0x0280002000e05b8cu, 0x0280002000e05b87u, 0x0280002000e05b92u,
		0x0280002000e05b91u, 0x0280002000e05b90u, 0x0280002000e05b8fu,
		0x0280002000e05b8bu, 0x0280002000e05b8au, 0x0280002000e05b89u,
		0x0280002000e05b88u, 0x0230022000b973d9u, 0x0238162000d19bdcu,
		0x01f0022000b573d7u, 0x01a8042000952559u, 0x01a8042000952558u,
		0x0210042000c1868au, 0x0218004000c98b02u, 0x0320006001223809u,
		0x0320006001223809u, 0x0320006001223809u, 0x0320006001223809u,
		0x0320006001223a27u, 0x0320006001223a27u, 0x0320006001223a27u,
		0x0320006001223a27u, 0x03280060012a4807u, 0x03280060012a4807u,
		0x03280060012a4807u, 0x03280060012a4807u, 0x03280060012a4b10u,
		0x03280060012a4b10u, 0x03280060012a4b10u, 0x03280060012a4b10u,
		0x032000600122381fu, 0x032000600122381fu, 0x032000600122381fu,
		0x032000600122381fu, 0x0320006001223b35u, 0x0320006001223b52u,
		0x0320006001223b52u, 0x0320006001223b52u, 0x0320006001223b52u,
		0x0320006001223b38u, 0x0320006001223facu, 0x0320006001223facu,
		0x0320006001223facu, 0x0320006001223facu, 0x033000810132584fu,
		0x033000810132584fu, 0x033000810132584fu, 0x033000810132584fu,
		0x0320006101223861u, 0x03380061000e6861u, 0x0340006101385861u,
		0x0348006101427b1au, 0x03500061014a887fu, 0x0218006000c989f1u,
		0x0218006000c989f1u, 0x02200060000d8f9eu, 0x02200060000d8f9fu,
		0x02200060000d8f9cu, 0x03280060012a4808u, 0x03280060012a4810u,
		0x02200060000d8f9du, 0x035800600152995eu, 0x035800600152995eu,
		0x0320006001223809u, 0x0320006001223a27u, 0x03280060012a4807u,
		0x03280060012a4b10u, 0x032000600122381fu, 0x0320006001223b52u,
		0x0320006001223facu, 0x033000810132584fu, 0x0320006001223809u,
		0x0320006001223a27u, 0x03280060012a4807u, 0x03280060012a4b10u,
		0x032000600122381fu, 0x0320006001223b52u, 0x0320006001223facu,
		0x033000810132584fu, 0x0320006001223809u, 0x0320006001223a27u,
		0x03280060012a4807u, 0x03280060012a4b10u, 0x032000600122381fu,
		0x0320006001223b52u, 0x0320006001223facu, 0x033000810132584fu,
		0x03300081013258b0u, 0x03300081013258b0u, 0x03600060015aaaa7u,
		0x02200060000d8a0bu, 0x02200060000d8a0bu, 0x036800ac01485aa3u,
		0x036800ac01485aa4u, 0x0320006001223b35u, 0x0320006001223b38u,
		0x032000600122395eu, 0x0320006001223b00u, 0x0320006001223b01u,
		0x03280060012a4aeau, 0x03280060012a4aedu, 0x0320006001223b34u,
		0x0320006001223b37u, 0x0320006001223b34u, 0x0320006001223b0du,
		0x0320006001223b00u, 0x0320006001223b01u, 0x03280060012a4aeau,
		0x03280060012a4aedu, 0x0320006001223b34u, 0x0320006001223b37u,
		0x0320006001223b34u, 0x0320006001223b0du, 0x0320006001223b00u,
		0x0320006001223b01u, 0x03280060012a4aeau, 0x03280060012a4aedu,
		0x0320006001223b34u, 0x0320006001223b37u, 0x0320006001223b34u,
		0x0320006001223b0du, 0x0320006001223b00u, 0x0320006001223b01u,
		0x03280060012a4aeau, 0x03280060012a4aedu, 0x0320006001223b34u,
		0x0320006001223b37u, 0x0320006001223b34u, 0x0320006001223b0du,
		0x0320006001223b00u, 0x0320006001223b01u, 0x03280060012a4aeau,
		0x03280060012a4aedu, 0x0320006001223b34u, 0x0320006001223b37u,
		0x0320006001223b34u, 0x0320006001223b0du, 0x0320006001223b00u,
		0x0320006001223b01u, 0x03280060012a4aeau, 0x03280060012a4aedu,
		0x0320006001223b34u, 0x0320006001223b37u, 0x0320006001223b34u,
		0x0320006001223b0du, 0x0218006000c988afu, 0x02200060000d896du,
		0x0218006000c988afu, 0x02200060000d8972u, 0x02200060000d8971u,
		0x03600060015aab94u, 0x03600060015aa9deu, 0x03300081013258b0u,
		0x03300081013258b0u, 0x03280060012a4a26u, 0x0320006001223a24u,
		0x03600060015aaa1cu, 0x03600060015aa95eu, 0x03600060015aa8dbu,
		0x03600060015aa95du, 0x03300081013258b0u, 0x03300081013258b0u,
		0x03280060012a4a26u, 0x0320006001223a24u, 0x03600060015aaa1cu,
		0x03600060015aa95eu, 0x03600060015aa8dbu, 0x03600060015aa95du,
		0x02200060000d89f4u, 0x02200060000d88ebu, 0x0228006000c85ba4u,
		0x02200060000d88eau, 0x0228006000c85ba3u, 0x02200060000d89f5u,
		0x02200060000d8803u, 0x02200060000d8805u, 0x02200060000d8827u,
		0x02200060000d8825u, 0x0320006001223960u, 0x03200060012238dau,
		0x0320006001223960u, 0x03200060012238dau, 0x036800ac01485ae0u,
		0x036800ac01485ae1u, 0x01701620000cf5a8u, 0x01780020007c5da8u,
		0x01881620000d0da8u, 0x01780020007c5da8u, 0x0208022000755c00u,
		0x01a80220009523edu, 0x0208022000755c01u, 0x01a80220009523eeu,
		0x01a8022000952411u, 0x0208022000755c30u, 0x01a80220009523f3u,
		0x01a802200095240cu, 0x0208022000755bfbu, 0x01a80220009523eau,
		0x01a8022000952412u, 0x0208022000755c31u, 0x01a80220009523f4u,
		0x01a802200095240du, 0x0208022000755bfcu, 0x01a80220009523ebu,
		0x01d0172000b0fc5cu, 0x01c8032000ad5c47u, 0x01680a200074ec1eu,
		0x01680e200074ec1bu, 0x01680e200074ec05u, 0x01b01820009d3459u,
		0x01c0162000a94c7fu, 0x01c0162000a94c55u, 0x01c0162000a94f86u,
		0x01c0162000a94f89u, 0x01c0162000a94be0u, 0x0370162000a54bdeu,
		0x01c0162000a94be5u, 0x01681b200074ec1fu, 0x01681b200074ec08u,
		0x01680d200074ec03u, 0x02a0002000745c1au, 0x02a0002000745c04u,
		0x01a8032000952415u, 0x0208032000755c4eu, 0x0208032000755c41u,
		0x01a8032000952413u, 0x0208032000755c3eu, 0x01a8032000952416u,
		0x0208032000755c4fu, 0x0208032000755c42u, 0x01a8032000952414u,
		0x0208032000755c3fu, 0x0268002000a05c1du, 0x0378102000a1441cu,
		0x0378102000a14406u, 0x0268002000a05c07u, 0x01c8022000ad5f76u,
		0x0208022000755f74u, 0x01d0162000b0ff79u, 0x01d80220009123abu,
		0x01a80220009523a9u, 0x01d0162000b0fbaeu, 0x01d80220009125b8u,
		0x01a80220009525b6u, 0x01d0162000b0fdbbu, 0x01c81a2000ad5c34u,
		0x01d0162000b0fc54u, 0x01c8042000ad5c27u, 0x01d0192000b0fc50u,
		0x01c8032000ad5c18u, 0x01c80b2000ad5c2fu, 0x01c80b2000ad5c69u,
		0x01c8042000ad5c4cu, 0x01d802200091277eu, 0x01a802200095277cu,
		0x01d0162000b0ff81u, 0x01d8022000912582u, 0x01a8022000952579u,
		0x01d0162000b0fd85u, 0x01d8022000912493u, 0x01a8022000952491u,
		0x01d0162000b0fc96u, 0x01d8022000912571u, 0x01a802200095256fu,
		0x01d0162000b0fd74u, 0x01c8022000ad5c6au, 0x01c8032000ad5c73u,
		0x01c8022000ad5c5fu, 0x01c8022000ad5c32u, 0x01c8032000ad5c43u,
		0x0208022000755bfdu, 0x01c8022000ad5c6bu, 0x01c8032000ad5c74u,
		0x01c8022000ad5c60u, 0x01c8022000ad5c33u, 0x01c8032000ad5c44u,
		0x0208022000755bfeu, 0x01c8032000ad5c78u, 0x01c80c2000ad5c7au,
		0x01c0172000a94c84u, 0x01c0192000a94c7eu, 0x01c8042000ad5c66u,
		0x01c8042000ad5c68u, 0x01c8032000ad5c72u, 0x01c80c2000ad5c76u,
		0x01c0172000a94c82u, 0x01c0192000a94c7cu, 0x01c8042000ad5c62u,
		0x01c8042000ad5c64u, 0x01f81620008d1daeu, 0x01f81620008d1daeu,
		0x03800720000ddda4u, 0x03800520000ddda3u, 0x03800820000ddda5u,
		0x03800620000ddda6u, 0x01a8022000952410u, 0x0208022000755c2eu,
		0x01a80220009523f2u, 0x01a802200095240bu, 0x0208022000755bfau,
		0x01a80220009523e9u, 0x0388022000a2bc3au, 0x0298022000c1d3f6u,
		0x0388022000a2bc02u, 0x0298022000c1d3efu, 0x0298022000c1d40eu,
		0x0388022000a2bc2cu, 0x0298022000c1d3f0u, 0x0298022000c1d409u,
		0x0388022000a2bbf8u, 0x0298022000c1d3e7u, 0x0388022000a2bc38u,
		0x0298022000c1d3f5u, 0x0388022000a2bbffu, 0x0298022000c1d3ecu,
		0x01c80b2000ad5c6du, 0x01c81a2000ad5c6eu, 0x01c0162000a94c80u,
		0x01c80b2000ad5c39u, 0x01c81a2000ad5c3bu, 0x01c0162000a94c57u,
		0x01c81a2000ad5c6cu, 0x01c8032000ad5c86u, 0x01c8042000ad5c89u,
		0x01c81a2000ad5c37u, 0x01b01820009d348cu, 0x01c8022000ad5c6fu,
		0x01c8022000ad5c70u, 0x01c8022000ad5c3cu, 0x01c8022000ad5c3du,
		0x01c8022000ad5c8fu, 0x01c8022000ad5c8eu, 0x01f81620008d1daeu,
		0x01f81620008d1daeu, 0x01d0162000b0fc56u, 0x01c80b2000ad5c36u,
		0x01a8022000952753u, 0x01d8022000912755u, 0x01d0162000b0ff58u,
		0x0208022000755d4au, 0x01c8022000ad5d4cu, 0x01d0162000b0fd4fu,
		0x0208022000755f2fu, 0x0208022000755f30u, 0x02881620007cff32u,
		0x0208022000755f4eu, 0x0208022000755f4fu, 0x02881620007cff51u,
		0x01d80320009124cau, 0x01d80320009124adu, 0x01d0172000b0fccbu,
		0x01d0172000b0fcaeu, 0x01e0052000952e64u, 0x01e0062000952e65u,
		0x01e0052000952e62u, 0x01e0062000952e63u, 0x0210052000c183c7u,
		0x0210052000c183c8u, 0x016805200074ebc0u, 0x03900820010e1845u,
		0x03900820010e1844u, 0x0398082000e1c043u, 0x03900820010e1845u,
		0x03900820010e1844u, 0x01d80220009124d1u, 0x01d80220009124f1u,
		0x01a80220009524b5u, 0x01d80220009124b7u, 0x01d0162000b0fcbau,
		0x01a80220009524dbu, 0x01d80220009124ddu, 0x01d0162000b0fce0u,
		0x01a8022000952501u, 0x01d8022000912503u, 0x01d0162000b0fd06u,
		0x01a802200095251au, 0x01d802200091251cu, 0x01d0162000b0fd1fu,
		0x01d80220009124d4u, 0x01d80220009124f4u, 0x01a80220009524bcu,
		0x01d80220009124beu, 0x01d0162000b0fcc1u, 0x01a80220009524e2u,
		0x01d80220009124e4u, 0x01d0162000b0fce7u, 0x01a8022000952508u,
		0x01d802200091250au, 0x01d0162000b0fd0du, 0x01a8022000952521u,
		0x01d8022000912523u, 0x01d0162000b0fd26u, 0x01d80220009124d7u,
		0x01d80220009124f7u, 0x01a80220009524c3u, 0x01d80220009124c5u,
		0x01d0162000b0fcc8u, 0x01a80220009524e9u, 0x01d80220009124ebu,
		0x01d0162000b0fceeu, 0x01a802200095250fu, 0x01d8022000912511u,
		0x01d0162000b0fd14u, 0x01a8022000952528u, 0x01d802200091252au,
		0x01d0162000b0fd2du, 0x01d80320009124ffu, 0x01d80320009124afu,
		0x01d0172000b0fd00u, 0x01d0172000b0fcb0u, 0x03a0004001605f9au,
		0x03a0004001605af0u, 0x0228004000c85ba4u, 0x0228004000c85ba3u,
		0x014400000040866fu, 0x014400000040866eu, 0x014400000040866du,
		0x014400000040866bu, 0x014400000040866cu, 0x0144000000408671u,
		0x0144000000408670u, 0x014400000040866au, 0x0144000000408668u,
		0x0144000000408669u, 0x00040000000005edu, 0x00040000000005edu,
		0x01440000004086c3u, 0x01440000004086c3u, 0x0144000000408672u,
		0x0144000000408673u, 0x01400000004086ccu, 0x01400000004086cfu,
		0x01400000004086cdu, 0x01400000004086ceu, 0x0140000000408605u,
		0x0140000000408610u, 0x0140000000408606u, 0x014000000040860bu,
		0x014000000040860cu, 0x014000000040860fu, 0x014000000040860du,
		0x014000000040860eu, 0x014000000040802au, 0x0140000000408033u,
		0x014000000040802eu, 0x0140000000408395u, 0x014000000040802cu,
		0x0140000000408035u, 0x014000000040835fu, 0x014000000040802du,
		0x014000000040802bu, 0x01300000004059cfu, 0x0130000000405b3fu,
		0x000000000000053bu, 0x000000000000053au, 0x014000000040853du,
		0x014000000040853cu, 0x01400000004086ccu, 0x01400000004086ccu,
		0x01400000004086cfu, 0x01400000004086cfu, 0x01400000004086cdu,
		0x01400000004086cdu, 0x01400000004086ceu, 0x01400000004086ceu,
		0x01400000004086d9u, 0x01400000004086d9u, 0x01400000004086e2u,
		0x01400000004086e2u, 0x01400000004086dau, 0x01400000004086dau,
		0x01400000004086e1u, 0x01400000004086e1u, 0x01400000004086d5u,
		0x01400000004086d5u, 0x01400000004086d8u, 0x01400000004086d8u,
		0x01400000004086d6u, 0x01400000004086d6u, 0x01400000004086d7u,
		0x01400000004086d7u, 0x014000000040864au, 0x0140000000408648u,
		0x0140000000408649u, 0x0140000000408655u, 0x0140000000408656u,
		0x014000000040864cu, 0x0140000000408650u, 0x014000000040864eu,
		0x014000000040864fu, 0x0140000000408652u, 0x0140000000408653u,
		0x0140000000408651u, 0x0140000000408658u, 0x014000000040865du,
		0x014000000040865au, 0x0140000000408029u, 0x01400000004081dcu,
		0x01400000004081ddu
	},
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
	/* shp: shapes */
	{
		0x00000000u, 0x0002b881u, 0x00012082u, 0x00013383u, 0x00012084u,
		0x0002bc85u, 0x00004086u, 0x0001d886u, 0x00012407u, 0x00012884u,
		0x00013084u, 0x00013888u, 0x0003b483u, 0x0002c086u, 0x00014089u,
		0x0003b68au, 0x0002c48bu, 0x00014889u, 0x00015089u, 0x00015889u,
		0x0002c88bu, 0x0002cc8bu, 0x00012c05u, 0x00011486u, 0x00010886u,
		0x0002d086u, 0x00016089u, 0x00012883u, 0x0001338cu, 0x0003b88du,
		0x0000408eu, 0x0002d48fu, 0x0000f10eu, 0x0002d88fu, 0x00004090u,
		0x00040a91u, 0x00040b91u, 0x00016889u, 0x00005092u, 0x0000d08eu,
		0x0001ed8eu, 0x0001308eu, 0x0001d80eu, 0x0000f113u, 0x0002dc94u,
		0x0002e094u, 0x0003ba8eu, 0x0003208eu, 0x0001e90eu, 0x00013493u,
		0x0002e495u, 0x00017096u, 0x00000097u, 0x00013a0cu, 0x0000fe86u,
		0x0001220cu, 0x00017898u, 0x0001000eu, 0x00013a19u, 0x0000409au,
		0x0001918eu, 0x0001809bu, 0x0002e88fu, 0x0000f08eu, 0x0003bc8eu,
		0x00025193u, 0x0002ec93u, 0x0001889cu, 0x0002f095u, 0x0002f48fu,
		0x0000f00eu, 0x0002f893u, 0x0001909du, 0x0003be9eu, 0x0002fc9fu,
		0x000198a0u, 0x0001a09du, 0x0001a89du, 0x0003c0a1u, 0x0000ef8eu,
		0x0001d813u, 0x000060a2u, 0x0003c2a3u, 0x0003c4a3u, 0x00018493u,
		0x00019493u, 0x00011493u, 0x0001d793u, 0x0003c6a3u, 0x0001f213u,
		0x0001da13u, 0x0001d713u, 0x00023493u, 0x000300a4u, 0x0001e98eu,
		0x0003c8a5u, 0x0003caa5u, 0x0001b0a6u, 0x0001b8a6u, 0x00030493u,
		0x0001c0a6u, 0x00030893u, 0x00030c93u, 0x00031093u, 0x00031493u,
		0x0003cc8eu, 0x0003189fu, 0x00031c93u, 0x0002ec13u, 0x0001c89du,
		0x00032093u, 0x00032493u, 0x00032893u, 0x00032c93u, 0x0003ce8eu,
		0x00033093u, 0x0000f093u, 0x00033493u, 0x00030413u, 0x00033893u,
		0x00033ca7u, 0x0003d0a5u, 0x000340a8u, 0x0003d2a9u, 0x00026a13u,
		0x00025093u, 0x00034493u, 0x00034893u, 0x00025993u, 0x0001d0aau,
		0x0003d48eu, 0x0003d68eu, 0x00034c93u, 0x00035093u, 0x00035493u,
		0x00035893u, 0x0001d893u, 0x00035c93u, 0x0001d8abu, 0x000360acu,
		0x00036499u, 0x000368adu, 0x0003d88eu, 0x0003da8eu, 0x0003dca5u,
		0x0001e0abu, 0x00036cacu, 0x0003de8eu, 0x0001d78eu, 0x0003e08eu,
		0x0003e28eu, 0x0001e8a6u, 0x0003709fu, 0x000374aeu, 0x0001f0a6u,
		0x0000fd93u, 0x00026a93u, 0x00025213u, 0x00025113u, 0x0001d993u,
		0x0000f013u, 0x00037893u, 0x00037c93u, 0x00038093u, 0x0003e48eu,
		0x0003e6a5u, 0x0003e88eu, 0x0003ea8eu, 0x0003eca1u, 0x00012082u,
		0x000384afu, 0x0000e095u, 0x00038886u, 0x000020b0u, 0x0003ee8au,
		0x0003f08au, 0x0001f8b1u, 0x0003f28au, 0x0003f48au, 0x00007215u,
		0x0003f68au, 0x0003f88au, 0x0003fa8au, 0x0003fc8au, 0x000200b1u,
		0x000208b1u, 0x0003fe8eu, 0x0004008eu, 0x000070b2u, 0x000080b2u,
		0x000090b2u, 0x00003b15u, 0x0000a0b2u, 0x0000b0b2u, 0x00004086u,
		0x0001280au, 0x000210b3u, 0x000218b3u, 0x000220a0u, 0x0001f9a1u,
		0x00038cb4u, 0x000201a1u, 0x0000c0b5u, 0x000228b6u, 0x0003109fu,
		0x000390a4u, 0x0000e086u, 0x0002309bu, 0x000238b7u, 0x00040cb8u,
		0x00040db8u, 0x00040eb8u, 0x00040fb8u, 0x000410b8u, 0x00040282u,
		0x000411b8u, 0x000394b9u, 0x000398b9u, 0x00039cb9u, 0x0004049eu,
		0x000406a5u, 0x0004089eu, 0x0000309eu, 0x0002409bu, 0x0002342eu,
		0x000248b7u, 0x000114bau, 0x0000d0bbu, 0x0000e0bbu, 0x0001c413u,
		0x000250bcu, 0x000258bcu, 0x000260bcu, 0x00023414u, 0x000268bdu,
		0x000270bdu, 0x000278beu, 0x000280bfu, 0x0003a0c0u, 0x00019913u,
		0x000288bdu, 0x000290bcu, 0x0003a493u, 0x000298c1u, 0x0001bd0eu,
		0x0000f0c2u, 0x0003a8a7u, 0x0003acc0u, 0x000191c3u, 0x0001b2c3u,
		0x0001bd44u, 0x0002ec93u, 0x0001b20eu, 0x000100c5u, 0x0002623du,
		0x000110c5u, 0x0002a0c6u, 0x0003b0adu, 0x0002a8c7u, 0x0002b0bdu,
		0x00010006u, 0x00030406u
	},
	/* root: root entries */
	{
		0x00000008u, 0x00000009u, 0x0000000au, 0x0000000bu, 0x0000000cu,
		0x0000000du, 0x0000000eu, 0x0000000fu, 0x00000017u, 0x00000018u,
		0x00000019u, 0x0000001au, 0x0000001bu, 0x0000001cu, 0x0000001du,
		0x0000001eu, 0x0000001fu, 0x00000020u, 0x00000021u, 0x00000022u,
		0x00000023u, 0x00000024u, 0x00000025u, 0x00000026u, 0x00000043u,
		0x00000043u, 0x00000043u, 0x00000043u, 0x00000043u, 0x00000043u,
		0x00000043u, 0x00000043u, 0x00000044u, 0x00000044u, 0x00000044u,
		0x00000044u, 0x00000044u, 0x00000044u, 0x00000044u, 0x00000044u,
		0x00000050u, 0x00000051u, 0x00000052u, 0x00000053u, 0x00000054u,
		0x00004055u, 0x00000057u, 0x00004058u, 0x0000007fu, 0x00000080u,
		0x00000081u, 0x00000082u, 0x00000083u, 0x00000084u, 0x00000085u,
		0x00007086u, 0x0000009au, 0x0000b09bu, 0x0000009du, 0x0000009eu,
		0x0000009fu, 0x0000c0a0u, 0x000000a3u, 0x0000c0a4u, 0x000000a7u,
		0x000000a8u, 0x000000a9u, 0x0000c0aau, 0x000000adu, 0x0000c0aeu,
		0x000000b1u, 0x0000c0b2u, 0x000000b5u, 0x000000b5u, 0x000000b5u,
		0x000000b5u, 0x000000b5u, 0x000000b5u, 0x000000b5u, 0x000000b5u,
		0x000000b6u, 0x000000b6u, 0x000000b6u, 0x000000b6u, 0x000000b6u,
		0x000000b6u, 0x000000b6u, 0x000000b6u, 0x000000cfu, 0x000000d0u,
		0x000000d1u, 0x000000d2u, 0x000000d3u, 0x000000d4u, 0x000000d5u,
		0x000090d6u, 0x00000182u, 0x00000183u, 0x00000184u, 0x00016185u,
		0x00000188u, 0x00000189u, 0x0000018au, 0x0000018bu, 0x000001a7u,
		0x000001a8u, 0x000001a9u, 0x000001aau, 0x000001abu, 0x000001acu,
		0x000171adu, 0x000181afu, 0x0000028bu, 0x0000028bu, 0x0000028bu,
		0x0000028bu, 0x0000028bu, 0x0000028bu, 0x0000028bu, 0x0000028bu,
		0x0000030eu, 0x0000030eu, 0x0000030eu, 0x0000030eu, 0x0000030eu,
		0x0000030eu, 0x0000030eu, 0x0000030eu, 0x0000030fu, 0x00000310u,
		0x00000311u, 0x00000312u, 0x00000313u, 0x00000314u, 0x00032315u,
		0x00033318u, 0x0000031eu, 0x0000031fu, 0x00000320u, 0x00000321u,
		0x00000322u, 0x00000323u, 0x00034324u, 0x00000341u, 0x00000342u,
		0x00000343u, 0x00000344u, 0x00000345u, 0x00000346u, 0x00000347u,
		0x00000348u, 0x00000349u, 0x00000357u, 0x00000358u, 0x0001e359u,
		0x0002735du, 0x0002035eu, 0x00020360u, 0x00020362u, 0x00038364u,
		0x00000374u, 0x00000374u, 0x00000374u, 0x00000374u, 0x00000374u,
		0x00000374u, 0x00000374u, 0x00000374u, 0x00001045u, 0x00001045u,
		0x00001045u, 0x00001045u, 0x00001045u, 0x00001045u, 0x00001045u,
		0x00001045u, 0x00001047u, 0x00001047u, 0x00001047u, 0x00001047u,
		0x00001047u, 0x00001047u, 0x00001047u, 0x00001047u, 0x0000505au,
		0x0000505au, 0x0000505au, 0x0000505au, 0x0000505au, 0x0000505au,
		0x0000505au, 0x0000505au, 0x0000518cu, 0x0000518du, 0x0000018eu,
		0x0000518fu, 0x00000190u, 0x00000191u, 0x00000192u, 0x00000193u,
		0x0000530du, 0x0000530du, 0x0000530du, 0x0000530du, 0x0000530du,
		0x0000530du, 0x0000530du, 0x0000530du, 0x0000605bu, 0x00006063u,
		0x0000606bu, 0x00006073u, 0x0000007bu, 0x0000007cu, 0x0000007du,
		0x0000007eu, 0x000060b7u, 0x000060bfu, 0x000000c7u, 0x000000c8u,
		0x000000c9u, 0x000000cau, 0x0000d0cbu, 0x0000d0cdu, 0x000060d9u,
		0x000060e1u, 0x000060e9u, 0x000060f1u, 0x000000f9u, 0x000000fau,
		0x000030fbu, 0x000000fdu, 0x00008087u, 0x00000089u, 0x00000089u,
		0x00000089u, 0x00000089u, 0x00000089u, 0x00000089u, 0x00000089u,
		0x0000908au, 0x0000908du, 0x00000090u, 0x00000091u, 0x0000a092u,
		0x0000a095u, 0x00000098u, 0x00000099u, 0x0000e0feu, 0x0000f107u,
		0x0001012cu, 0x00011139u, 0x0001214au, 0x00013158u, 0x00014163u,
		0x00015173u, 0x0001e217u, 0x0001e21bu, 0x0001f21fu, 0x00020224u,
		0x00020226u, 0x00020228u, 0x0002122au, 0x0002022eu, 0x0001e29eu,
		0x0001e2a2u, 0x0001e2a6u, 0x000292aau, 0x0001e2adu, 0x0001e2b1u,
		0x0001e2b5u, 0x0001e2b9u, 0x0001e2deu, 0x0002c2e2u, 0x0002c2e8u,
		0x0002d2eeu, 0x000202f4u, 0x000202f6u, 0x000202f8u, 0x000272fau,
		0x0001e4dcu, 0x0001e4e0u, 0x0001e4e4u, 0x000294e8u, 0x0001e4ebu,
		0x0001e4efu, 0x0001e4f3u, 0x0001e4f7u, 0x0002026cu, 0x0002026eu,
		0x0001e270u, 0x0001e274u, 0x0001e278u, 0x0001e27cu, 0x00020280u,
		0x00020282u, 0x0002028cu, 0x0001e28eu, 0x00028292u, 0x00028294u,
		0x00020296u, 0x00020298u, 0x0002029au, 0x0002029cu, 0x000202bdu,
		0x000202bfu, 0x000202c1u, 0x000202c3u, 0x000202c5u, 0x000202c7u,
		0x000202c9u, 0x000202cbu, 0x000202cdu, 0x000202cfu, 0x000202d1u,
		0x000202d3u, 0x0002a2d5u, 0x0002a2d6u, 0x0002b2d7u, 0x000292dbu,
		0x00020386u, 0x00020388u, 0x0002038au, 0x0002038cu, 0x0002038eu,
		0x00020390u, 0x00020392u, 0x00020394u, 0x00020396u, 0x00020398u,
		0x0002039au, 0x0002039cu, 0x0002039eu, 0x000203a0u, 0x000393a2u,
		0x000203a5u, 0x000203a7u, 0x000203a9u, 0x000203abu, 0x000203adu,
		0x000203afu, 0x000203b1u, 0x000203b3u, 0x000203b5u, 0x000203c6u,
		0x000203c8u, 0x000203cau, 0x000203ccu, 0x000203ceu, 0x000203d0u,
		0x000203d2u, 0x0003b3d4u, 0x000203d6u, 0x000203d8u, 0x000203dau,
		0x000203dcu, 0x000203deu, 0x000203e0u, 0x000203e2u, 0x000203e4u,
		0x0002049bu, 0x0002049du, 0x0004649fu, 0x000204a1u, 0x000464a3u,
		0x000464a5u, 0x000204a7u, 0x000204a9u, 0x000204cau, 0x0001e4ccu,
		0x000284d0u, 0x000284d2u, 0x000204d4u, 0x000204d6u, 0x000204d8u,
		0x000204dau, 0x00022230u, 0x00000240u, 0x00023241u, 0x00024247u,
		0x0002524du, 0x00000251u, 0x00026252u, 0x00000267u, 0x0002a409u,
		0x0002a40au, 0x0002a40bu, 0x0002a40cu, 0x0002a40du, 0x0002a40eu,
		0x0002a40fu, 0x0002a410u, 0x0002a444u, 0x0002a445u, 0x0002a446u,
		0x0002a447u, 0x0002a448u, 0x0002a449u, 0x0002a44au, 0x0002044bu,
		0x0002a4fbu, 0x0002a4fcu, 0x0002a4fdu, 0x0002a4feu, 0x0002a4ffu,
		0x0002a500u, 0x0002a501u, 0x0002a502u, 0x0002a503u, 0x0002a504u,
		0x0002a505u, 0x0002a506u, 0x0002a507u, 0x0002a508u, 0x00048509u,
		0x0003f50bu, 0x0002a553u, 0x0002a554u, 0x0002a555u, 0x0002a556u,
		0x0002a557u, 0x0002a558u, 0x0002a559u, 0x0002a55au, 0x0002a55bu,
		0x0002a55cu, 0x0002a55du, 0x0002a55eu, 0x0002a55fu, 0x0002a560u,
		0x00039561u, 0x0002a564u, 0x0002a565u, 0x0002a566u, 0x0002a567u,
		0x0002a568u, 0x0002a569u, 0x0002a56au, 0x0002a56bu, 0x0002a56cu,
		0x0002a57cu, 0x0002a57du, 0x0002a57eu, 0x0002a57fu, 0x0002a580u,
		0x0002a581u, 0x0002a582u, 0x0002a583u, 0x0002a584u, 0x0002a585u,
		0x0002a586u, 0x0002a587u, 0x00050588u, 0x00050589u, 0x0005058au,
		0x0005058bu, 0x0002a59bu, 0x0002a59cu, 0x0002a59du, 0x0002a59eu,
		0x0005059fu, 0x000505a0u, 0x000505a1u, 0x000505a2u, 0x0002a5a3u,
		0x0002a5a4u, 0x0002a5a5u, 0x0002a5a6u, 0x0002a5a7u, 0x0002a5a8u,
		0x000505a9u, 0x0002a5aau, 0x0002a5abu, 0x0002a5acu, 0x0002a5adu,
		0x0002a5aeu, 0x0002a5afu, 0x0002a5b0u, 0x0002a5b1u, 0x0002a5b2u,
		0x0002a63fu, 0x0002a640u, 0x0002a641u, 0x0002a642u, 0x0002a643u,
		0x0002a644u, 0x0002a645u, 0x0002a646u, 0x0002a647u, 0x0002a648u,
		0x0002a649u, 0x0002a64au, 0x0002a64bu, 0x0002a64cu, 0x0002a64du,
		0x0002a64eu, 0x0002a661u, 0x0002a662u, 0x0002a663u, 0x0002a664u,
		0x0002a665u, 0x0002a666u, 0x0002a667u, 0x0002a668u, 0x0002a724u,
		0x0002a725u, 0x00050726u, 0x0002a727u, 0x0002a728u, 0x0002a729u,
		0x0005072au, 0x0002a72bu, 0x0002a72cu, 0x0002a72du, 0x0005072eu,
		0x0005072fu, 0x0005a730u, 0x0005a731u, 0x00048732u, 0x00067734u,
		0x0002a78eu, 0x0002a78fu, 0x0002a790u, 0x00041791u, 0x0002a793u,
		0x0002a794u, 0x0002a795u, 0x00041796u, 0x0002a798u, 0x0002a799u,
		0x0004179au, 0x0002a79cu, 0x0002a79du, 0x0002a79eu, 0x0006f79fu,
		0x000507a3u, 0x0002a7a4u, 0x0002a7a5u, 0x0002a7a6u, 0x000417a7u,
		0x0002a7a9u, 0x0002a7aau, 0x0002a7abu, 0x000417acu, 0x0002a917u,
		0x0002a918u, 0x0002a919u, 0x0002a91au, 0x0002a91bu, 0x0002a91cu,
		0x0002a91du, 0x0002a91eu, 0x0002a91fu, 0x0002a920u, 0x0002a921u,
		0x0002a922u, 0x0002a923u, 0x0002a924u, 0x0002a925u, 0x0002a926u,
		0x00030375u, 0x00020377u, 0x00020379u, 0x0002037bu, 0x0002037du,
		0x0002037fu, 0x00039381u, 0x00020384u, 0x0003054au, 0x0002a54cu,
		0x0002a54du, 0x0002a54eu, 0x0002a54fu, 0x0002a550u, 0x0002a551u,
		0x0002a552u, 0x0003534au, 0x0000034bu, 0x0003634cu, 0x00000350u,
		0x00037351u, 0x00037353u, 0x00000355u, 0x00000356u, 0x0003950du,
		0x00049510u, 0x00049513u, 0x0004a516u, 0x0002a51au, 0x0002a51bu,
		0x0002a51cu, 0x0004b51du, 0x0003a3b7u, 0x000203b8u, 0x000203bau,
		0x000203bcu, 0x000203beu, 0x000203c0u, 0x000203c2u, 0x000203c4u,
		0x000415ecu, 0x000415eeu, 0x000415f0u, 0x000415f2u, 0x000415f4u,
		0x000415f6u, 0x000415f8u, 0x000415fau, 0x00041600u, 0x00041602u,
		0x00041604u, 0x00041606u, 0x00041608u, 0x0004160au, 0x0004160cu,
		0x0004160eu, 0x0004161cu, 0x0004161eu, 0x00041620u, 0x00041622u,
		0x00041624u, 0x00041626u, 0x00041628u, 0x0004162au, 0x0004169au,
		0x0004169cu, 0x0004169eu, 0x000416a0u, 0x000416a2u, 0x000416a4u,
		0x000416a6u, 0x000416a8u, 0x000416aau, 0x000416acu, 0x000416aeu,
		0x000416b0u, 0x000416b2u, 0x000416b4u, 0x000416b6u, 0x000416b8u,
		0x0004181cu, 0x0005781eu, 0x0004181fu, 0x00041821u, 0x00041823u,
		0x00041825u, 0x00041827u, 0x00041829u, 0x000418a8u, 0x000418aau,
		0x000808acu, 0x000808afu, 0x000418b2u, 0x000418b4u, 0x000418b6u,
		0x000418b8u, 0x000418c6u, 0x000418c8u, 0x000808cau, 0x000808cdu,
		0x000418d0u, 0x000418d2u, 0x000418d4u, 0x000418d6u, 0x000418deu,
		0x000418e0u, 0x000418e2u, 0x000418e4u, 0x000418e6u, 0x000418e8u,
		0x000418eau, 0x000418ecu, 0x0004197au, 0x0004197cu, 0x0008697eu,
		0x00087982u, 0x00041985u, 0x00041987u, 0x00086989u, 0x0008798du,
		0x0004547eu, 0x00045484u, 0x0001f48au, 0x0002048fu, 0x00020491u,
		0x00020493u, 0x00021495u, 0x00020499u, 0x0004f56du, 0x0002a56eu,
		0x0002a56fu, 0x0002a570u, 0x0002a571u, 0x0002a572u, 0x0002a573u,
		0x0002a574u, 0x000507d0u, 0x000727d1u, 0x000727d3u, 0x000417d5u,
		0x0002a7d7u, 0x0002a7d8u, 0x000507d9u, 0x0005a7dau, 0x00050884u,
		0x00050885u, 0x00050886u, 0x00050887u, 0x00048888u, 0x0004188au,
		0x0004188cu, 0x0004188eu, 0x00056b13u, 0x00050b15u, 0x00056b16u,
		0x00050b18u, 0x00056b19u, 0x00050b1bu, 0x00056b1cu, 0x00050b1eu,
		0x00056b21u, 0x00050b23u, 0x00056b24u, 0x00050b26u, 0x00056b27u,
		0x00050b29u, 0x00056b2au, 0x00050b2cu, 0x00056b2fu, 0x00050b31u,
		0x00056b32u, 0x00050b34u, 0x00056b35u, 0x00050b37u, 0x00056b38u,
		0x00050b3au, 0x0005a870u, 0x00041871u, 0x0007e873u, 0x00041876u,
		0x0007f878u, 0x0004187eu, 0x00041880u, 0x00041882u, 0x0005ca94u,
		0x0005ca97u, 0x00065a9au, 0x00066a9eu, 0x0005caa2u, 0x0005caa5u,
		0x0005caa8u, 0x0005caabu, 0x000616c7u, 0x000616cdu, 0x000626d3u,
		0x000636d8u, 0x000636dau, 0x000636dcu, 0x000646deu, 0x000636e2u,
		0x000636e4u, 0x000636e6u, 0x000466e8u, 0x000636eau, 0x000466ecu,
		0x000466eeu, 0x000656f0u, 0x000656f4u, 0x00065704u, 0x00065708u,
		0x0006570cu, 0x00066710u, 0x00065714u, 0x00065718u, 0x0006571cu,
		0x00065720u, 0x000737dbu, 0x000737ddu, 0x000737dfu, 0x000737e1u,
		0x000737e3u, 0x000597e5u, 0x000747e7u, 0x000747ebu, 0x000737fcu,
		0x000737feu, 0x00073800u, 0x00073802u, 0x00073804u, 0x00059806u,
		0x00072808u, 0x0005a80au, 0x0007780bu, 0x0007480eu, 0x00073812u,
		0x00041814u, 0x0002a816u, 0x00041817u, 0x0002a819u, 0x0004181au,
		0x0007882bu, 0x0007982du, 0x0007a82fu, 0x0007b834u, 0x00041838u,
		0x0004183au, 0x0004183cu, 0x0004183eu, 0x00085aaeu, 0x00085ab1u,
		0x00085ab4u, 0x00085ab7u, 0x0006babau, 0x0006bac0u, 0x00073ac6u,
		0x000a0ac8u, 0x0008c9d5u, 0x0008c9d5u, 0x0008c9d5u, 0x0008c9d5u,
		0x0008c9d5u, 0x0008c9d5u, 0x0008c9d5u, 0x0008c9d5u, 0x0009db6eu,
		0x0009db70u, 0x0009db72u, 0x0009db74u, 0x0009db76u, 0x0009db78u,
		0x0009db7au, 0x0009db7cu, 0x00000010u, 0x00000011u, 0x00000012u,
		0x00000013u, 0x00000014u, 0x00000015u, 0x00000016u, 0x00000003u,
		0x00000027u, 0x00000028u, 0x00000029u, 0x0000002au, 0x0000002bu,
		0x0000002cu, 0x00000003u, 0x0000002du, 0x0000002eu, 0x0000002fu,
		0x00000030u, 0x00000031u, 0x00000032u, 0x00000033u, 0x00000003u,
		0x00000034u, 0x00000035u, 0x00000036u, 0x00000037u, 0x00000038u,
		0x00000039u, 0x0000003au, 0x00000003u, 0x0000003bu, 0x0000003cu,
		0x0000003du, 0x0000003eu, 0x0000003fu, 0x00000040u, 0x00000041u,
		0x00000003u, 0x00000042u, 0x00000284u, 0x00000285u, 0x00000286u,
		0x00000287u, 0x00005288u, 0x00005289u, 0x00000003u, 0x0002728au,
		0x000191b6u, 0x0001a1bdu, 0x00000200u, 0x00000201u, 0x00000003u,
		0x00003202u, 0x00000204u, 0x0001b205u, 0x00027418u, 0x00027419u,
		0x0002741au, 0x0002741bu, 0x0002741cu, 0x0002741du, 0x00000003u,
		0x0002a41eu, 0x00028a36u, 0x00093a38u, 0x00094a3au, 0x00000003u,
		0x0003ca3bu, 0x0003ca3cu, 0x00095a3du, 0x00096a45u, 0x0002a402u,
		0x0002a403u, 0x0002a404u, 0x0002a405u, 0x0002a406u, 0x0002a407u,
		0x00000003u, 0x0002a408u, 0x0002a575u, 0x0002a576u, 0x0002a577u,
		0x0002a578u, 0x0002a579u, 0x0002a57au, 0x0002a57bu, 0x00000003u,
		0x0002a7b4u, 0x0002a7b5u, 0x000507b6u, 0x0005a7b7u, 0x0002a7b8u,
		0x0002a7b9u, 0x000507bau, 0x00000003u, 0x0002a958u, 0x00050959u,
		0x0004895au, 0x0007295cu, 0x00000003u, 0x0004195eu, 0x00086960u,
		0x00087964u, 0x0005ca83u, 0x0009ca86u, 0x0005ca88u, 0x0009ca8bu,
		0x00057a8du, 0x0009ea8eu, 0x0009fa90u, 0x00000003u, 0x0006873au,
		0x0004973du, 0x00069740u, 0x0006a748u, 0x0002a74cu, 0x0002a74du,
		0x0005074eu, 0x00000003u, 0x000707c0u, 0x000707c2u, 0x000707c4u,
		0x000597c6u, 0x000717c8u, 0x000717cbu, 0x000727ceu, 0x00000003u,
		0x0007294bu, 0x0007294du, 0x0004194fu, 0x00041951u, 0x00000003u,
		0x00050953u, 0x00041954u, 0x00041956u, 0x00072968u, 0x0007296au,
		0x0004196cu, 0x0004196eu, 0x00000003u, 0x00088970u, 0x00041971u,
		0x00041973u, 0x000a1ae0u, 0x000a1ae3u, 0x000a2ae6u, 0x000a3ae9u,
		0x00056aebu, 0x00054aedu, 0x00073af1u, 0x00000003u, 0x00000003u,
		0x0004185fu, 0x00041861u, 0x00041863u, 0x00041865u, 0x00041867u,
		0x00050869u, 0x00000003u, 0x00000003u, 0x00054636u, 0x0002a63au,
		0x0002a63bu, 0x0002a63cu, 0x0002a63du, 0x0002a63eu, 0x00000003u,
		0x0002a787u, 0x00050788u, 0x0005a789u, 0x0005a78au, 0x0002a78bu,
		0x0004178cu, 0x00000003u, 0x0002a7aeu, 0x000507afu, 0x0005a7b0u,
		0x0005a7b1u, 0x0002a7b2u, 0x0002a7b3u, 0x00000003u, 0x0002b4abu,
		0x0002b4afu, 0x00000003u, 0x0002b4b3u, 0x0002b4b7u, 0x0002b4bbu,
		0x0002b4bfu, 0x0002a3f8u, 0x0002a3f9u, 0x0002a3fau, 0x0002a3fbu,
		0x0002a3fcu, 0x0002a3fdu, 0x00000003u, 0x00000003u, 0x0002a595u,
		0x0002a596u, 0x0002a597u, 0x0002a598u, 0x0002a599u, 0x0002a59au,
		0x00000003u, 0x00000003u, 0x0002e2fbu, 0x0002f2feu, 0x00000003u,
		0x00000003u, 0x00030301u, 0x00030303u, 0x00031305u, 0x0002930au,
		0x0003d41fu, 0x00000003u, 0x00000003u, 0x0002a423u, 0x0003e424u,
		0x0003f427u, 0x0003f429u, 0x0003f42bu, 0x00041891u, 0x00041893u,
		0x00041895u, 0x00041897u, 0x00000003u, 0x00041899u, 0x00000003u,
		0x0005089bu, 0x0005058fu, 0x00050590u, 0x00050591u, 0x00000003u,
		0x0002a592u, 0x0002a593u, 0x0002a594u, 0x00000003u, 0x00050852u,
		0x00041853u, 0x00072855u, 0x00041857u, 0x00055859u, 0x00000003u,
		0x0005485bu, 0x00000003u, 0x00054610u, 0x00059614u, 0x00000003u,
		0x00000003u, 0x0005a616u, 0x0005a617u, 0x00041618u, 0x0004161au,
		0x00054840u, 0x00054844u, 0x00054848u, 0x0007c84cu, 0x0004184eu,
		0x00041850u, 0x00000003u, 0x00000003u, 0x000585e0u, 0x000585e2u,
		0x000585e4u, 0x000585e6u, 0x00000003u, 0x00000003u, 0x000415e8u,
		0x000415eau, 0x0005889cu, 0x0005889eu, 0x000588a0u, 0x000588a2u,
		0x00000003u, 0x00000003u, 0x000418a4u, 0x000418a6u, 0x000588bau,
		0x000588bcu, 0x000588beu, 0x000588c0u, 0x00000003u, 0x00000003u,
		0x000418c2u, 0x000418c4u, 0x0005a65bu, 0x0005a65cu, 0x0005065du,
		0x00000003u, 0x0005065eu, 0x0005065fu, 0x00050660u, 0x00000003u,
		0x0006b74fu, 0x0006b755u, 0x0006775bu, 0x0006c761u, 0x00000003u,
		0x00000003u, 0x0006d765u, 0x00067769u, 0x000757efu, 0x000757f2u,
		0x000767f5u, 0x000507f7u, 0x000417f8u, 0x000417fau, 0x00000003u,
		0x00000003u, 0x00082900u, 0x00000003u, 0x00082902u, 0x00041904u,
		0x00082906u, 0x00041908u, 0x00000003u, 0x0005090au, 0x00083933u,
		0x00083934u, 0x00000003u, 0x00041935u, 0x00050937u, 0x0005a938u,
		0x00000003u, 0x00084939u, 0x00000003u, 0x00000003u, 0x0002764fu,
		0x0005d650u, 0x00000003u, 0x0005e653u, 0x0004f656u, 0x0001e657u,
		0x00000003u, 0x00000003u, 0x00027927u, 0x0005d928u, 0x00000003u,
		0x0005e92bu, 0x0004f92eu, 0x0001e92fu, 0x00000003u, 0x00000003u,
		0x00055911u, 0x00000003u, 0x0002a913u, 0x0002a914u, 0x0002a915u,
		0x0002a916u, 0x00000003u, 0x00000003u, 0x00094a76u, 0x00000003u,
		0x00094a77u, 0x00094a78u, 0x0009ca79u, 0x0005ca7bu, 0x00000003u,
		0x00000194u, 0x00000003u, 0x00000003u, 0x00000195u, 0x00000196u,
		0x00006197u, 0x0000619fu, 0x00000003u, 0x000656f8u, 0x00000003u,
		0x00000003u, 0x000636fcu, 0x000636feu, 0x00063700u, 0x00063702u,
		0x00000003u, 0x00088b86u, 0x00088b87u, 0x00088b88u, 0x00000003u,
		0x00000003u, 0x00088b89u, 0x00088b8au, 0x00000003u, 0x00088b8cu,
		0x00088b8du, 0x00088b8eu, 0x00000003u, 0x00000003u, 0x00088b8fu,
		0x00088b90u, 0x00000208u, 0x0001c209u, 0x00000003u, 0x0000020bu,
		0x00000003u, 0x0001d20cu, 0x00000216u, 0x00000003u, 0x0002a5b3u,
		0x0002a5b4u, 0x00000003u, 0x00000003u, 0x00000003u, 0x000415b5u,
		0x000505b7u, 0x000415b8u, 0x0002a67fu, 0x0002a680u, 0x0002a681u,
		0x00000003u, 0x0002a682u, 0x00000003u, 0x00050683u, 0x00000003u,
		0x00041684u, 0x00041686u, 0x00050688u, 0x00050689u, 0x0005068au,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00043437u, 0x0002743du,
		0x0003543eu, 0x0003543fu, 0x0001e440u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x000505ceu, 0x000505cfu, 0x000505d0u, 0x00000003u,
		0x000555d1u, 0x00000003u, 0x000545d3u, 0x00000003u, 0x0005a997u,
		0x00041998u, 0x0005a99au, 0x0004199bu, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0005599du, 0x0007fa65u, 0x00000003u, 0x00000003u,
		0x0007fa6bu, 0x00000003u, 0x00056a71u, 0x0005ba73u, 0x0007da74u,
		0x0008593eu, 0x0005a941u, 0x00056942u, 0x0005a944u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0002a945u, 0x0008a9c3u, 0x0008b9c4u,
		0x0008a9c5u, 0x0008b9c6u, 0x0008b9c7u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0008a9c8u, 0x0008b9c9u, 0x0008a9cau, 0x0008b9cbu,
		0x0008b9ccu, 0x00000003u, 0x00000003u, 0x00000003u, 0x0008e9e4u,
		0x0008f9ecu, 0x00000003u, 0x0008f9f4u, 0x000279fcu, 0x0003c9fdu,
		0x00000003u, 0x00000003u, 0x00097a4du, 0x00027a52u, 0x00000003u,
		0x00000003u, 0x0001ea53u, 0x00000003u, 0x00098a57u, 0x00099a59u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0002a44du,
		0x0002a44eu, 0x0004144fu, 0x0002a451u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0002a669u, 0x0002a66au, 0x0004866bu,
		0x0002a66du, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x0002a946u, 0x0002a947u, 0x00048948u, 0x0002a94au, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0003051fu, 0x00030521u,
		0x0004c523u, 0x0003f526u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0004168bu, 0x0004168du, 0x0004168fu, 0x00041691u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00056afbu,
		0x00050afdu, 0x00056afeu, 0x00050b00u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0005799fu, 0x000549a0u, 0x000549a4u,
		0x000549a8u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x0005a8d8u, 0x0005a8d9u, 0x000418dau, 0x000418dcu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0007faccu, 0x000a0ad2u,
		0x0007fad6u, 0x000a0adcu, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00088b57u, 0x00088b58u, 0x00088b59u, 0x00088b5au,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00088b5bu,
		0x00088b5cu, 0x00088b5du, 0x00088b5eu, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0005b62cu, 0x0005b62du, 0x0005b62eu, 0x00000003u,
		0x0005062fu, 0x00000003u, 0x00000003u, 0x0001e542u, 0x00000003u,
		0x0002a546u, 0x0002a547u, 0x00020548u, 0x00000003u, 0x00000003u,
		0x0006577fu, 0x00000003u, 0x0002a783u, 0x0002a784u, 0x00063785u,
		0x00000003u, 0x00000268u, 0x00000269u, 0x0000026au, 0x0000026bu,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0000046cu,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0000046du, 0x00000003u,
		0x0000046eu, 0x0000046fu, 0x00000472u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000473u, 0x00000003u, 0x00000474u, 0x00000475u,
		0x00000478u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000479u,
		0x00000003u, 0x0000047au, 0x0000047bu, 0x00002049u, 0x0000204bu,
		0x0000004du, 0x0000304eu, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x000203e6u, 0x000203e8u, 0x000203eau, 0x000203ecu,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x000279d1u,
		0x0003c9d2u, 0x000279d3u, 0x0003c9d4u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0002a3eeu, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0002a3efu, 0x0002a3f0u, 0x00000003u, 0x0002a3f1u,
		0x0002a3feu, 0x0002a3ffu, 0x0002a400u, 0x0002a401u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0002a456u, 0x0002a457u,
		0x0002a458u, 0x00000003u, 0x0002a459u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0002b528u, 0x0002b52cu, 0x0004d530u, 0x0004d534u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0002b76fu,
		0x0002b773u, 0x0006e777u, 0x0006e77bu, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0003c9dau, 0x0003c9dbu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x000419dcu, 0x0008d9deu, 0x00000003u,
		0x0003c9feu, 0x00000003u, 0x000889ffu, 0x0003ca00u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00090a01u, 0x0004042du, 0x0004042fu,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00041431u, 0x00042433u,
		0x00000003u, 0x0004145au, 0x0004145cu, 0x0002a45eu, 0x0004145fu,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00041675u,
		0x00041677u, 0x00041679u, 0x0004167bu, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00048693u, 0x00048695u, 0x0002a697u,
		0x00048698u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x000545c4u, 0x000545c8u, 0x000505ccu, 0x000505cdu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00088b53u, 0x00088b54u,
		0x00088b55u, 0x00088b56u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00088b6au, 0x00088b6bu, 0x00088b6cu, 0x00088b6du,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0008a9b3u,
		0x0008b9b4u, 0x0008a9b5u, 0x0008b9b6u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0008a9b7u, 0x0008b9b8u, 0x0008a9b9u,
		0x0008b9bau, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x0008a9bbu, 0x0008b9bcu, 0x0008a9bdu, 0x0008b9beu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0008a9bfu, 0x0008b9c0u,
		0x0008a9c1u, 0x0008b9c2u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0008a9cdu, 0x0008b9ceu, 0x0008a9cfu, 0x0008b9d0u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00091a16u,
		0x00092a1eu, 0x00091a26u, 0x00092a2eu, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0009aa5du, 0x0009aa5fu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0009ba61u, 0x0009ba63u,
		0x0009db7eu, 0x0009db80u, 0x0009db82u, 0x0009db84u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00088b43u,
		0x00088b44u, 0x00088b45u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00088b48u, 0x00088b49u, 0x00088b4au,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x000a5b0cu, 0x00050b11u, 0x00050b12u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x000203f2u, 0x000203f4u, 0x000203f6u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00027461u,
		0x00000003u, 0x0002a462u, 0x0002a463u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x000418eeu, 0x00000003u, 0x000818f0u,
		0x000818f8u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0002a7bdu,
		0x000507beu, 0x0005a7bfu, 0x00000003u, 0x00000003u, 0x00000003u,
		0x0005058cu, 0x00000003u, 0x00000003u, 0x0005058du, 0x0002a58eu,
		0x00000003u, 0x00000003u, 0x00059975u, 0x00072977u, 0x0002a979u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0009db4du, 0x0009db4fu,
		0x00000003u, 0x00000003u, 0x00088b51u, 0x00000003u, 0x000515bau,
		0x000525bfu, 0x000535c1u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00088b92u, 0x00088b93u, 0x00088b94u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0002a413u, 0x0002a414u,
		0x0002a415u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0002a452u, 0x0002a453u, 0x00041454u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0002a671u,
		0x0002a672u, 0x00048673u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0005066eu, 0x0005066fu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00050670u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x000415fcu,
		0x000415feu, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x000506bcu, 0x0002a6bdu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00050b1fu, 0x00050b20u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00050b2du, 0x00050b2eu,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00055b01u, 0x00055b03u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00055b3bu,
		0x00055b3du, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0005a6bau, 0x0005a6bbu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x0005a9afu, 0x0005a9b0u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00086990u, 0x00087994u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00088b46u, 0x00088b47u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00088b4bu,
		0x00088b4cu, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0009da7eu, 0x00087a80u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0008ba04u,
		0x00000003u, 0x0008ba05u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000466u, 0x00000467u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000468u, 0x00000469u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x000415dcu, 0x00000003u,
		0x000415deu, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00056af5u, 0x00050af7u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x0000047cu, 0x00000003u, 0x00000003u, 0x00000003u, 0x0000047du,
		0x00000003u, 0x00000003u, 0x0000046au, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0000046bu, 0x00000003u, 0x00000003u, 0x00000470u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000471u, 0x00000003u,
		0x00000003u, 0x00000476u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000477u, 0x00000003u, 0x00000003u, 0x0002b4c3u, 0x000474c7u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0003c416u,
		0x0003c417u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00056af8u, 0x00050afau, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0005c630u, 0x0005c633u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0005c90bu, 0x0005c90eu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0003c9e2u, 0x00000003u,
		0x0003c9e3u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x000a6b5fu, 0x000a7b66u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00027b95u, 0x00000003u, 0x000a8b96u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x0002a411u, 0x0002a412u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0002a7bbu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0002a7bcu, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0002b538u, 0x0002b53cu, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x000505dau,
		0x000505dbu, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x0005067du, 0x0005067eu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00050b05u, 0x00050b06u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00050b07u, 0x00050b08u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0007d86au, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0005486cu, 0x00000003u, 0x00000003u, 0x00091a06u,
		0x00092a0eu, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x000a4b09u, 0x00088b0bu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0002a464u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0005a967u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0004e540u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0005f6c3u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x0005fb3fu, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00088b52u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x000546bfu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0008ba03u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x000565d7u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0005a9b1u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00056af3u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x0005a890u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00088b8bu, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00088b91u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x000575d9u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x000899acu,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x000a8b68u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0005ca91u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00044465u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x0004f6beu, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x0004f9b2u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x000606c5u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00060b41u, 0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u,
		0x00000003u, 0x00000003u, 0x00000003u, 0x00000003u
	},
	/* osz: operand-size policies: 8 x 2 bits, log2 bytes */
	{
		0xf669, 0xffaa, 0xffaa, 0xf769, 0xff69, 0xff69, 0xff69, 0xfaa5,
		0xfaaa, 0xa669, 0xfaa5
	},
	/* d8: disp8 tuples: log2 N for L'L 0, 1, 2 and broadcast, 3 bits each */
	{
		0x0000, 0x02d1, 0x23ac, 0x25ac, 0x27ac, 0x09ac, 0x09ac, 0x09ac,
		0x09ac, 0x09ac, 0x2163, 0x2363, 0x2563, 0x0763, 0x0763, 0x0763,
		0x0763, 0x0924, 0x0924, 0x0924, 0x07ab, 0x0000, 0x0249, 0x0492,
		0x1492, 0x06db, 0x231a, 0x051a, 0x051a, 0x0924, 0x06db, 0x0924,
		0x0924, 0x0b6d, 0x0b6d
	},
	/* pfx_set: prefix scan: bits set, index = prefix code + 11 * (64-bit mode) */
	{
		0x0020, 0x2040, 0x0060, 0x4080, 0x00a0, 0x00c0, 0x0001, 0x0002,
		0x0004, 0x0010, 0x0008, 0x0000, 0x2000, 0x0000, 0x4000, 0x00a0,
		0x00c0, 0x0001, 0x0002, 0x0004, 0x0010, 0x0008
	},
	/* pfx_clr: prefix scan: bits cleared */
	{
		0x00e0, 0x00e0, 0x00e0, 0x00e0, 0x00e0, 0x00e0, 0x0000, 0x0000,
		0x0000, 0x0008, 0x0010, 0x0000, 0x0000, 0x0000, 0x0000, 0x00e0,
		0x00e0, 0x0000, 0x0000, 0x0000, 0x0008, 0x0010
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
	/* rix: root block index */
	{
		0x0000, 0x0340, 0x0008, 0x0010, 0x0348, 0x0350, 0x0358, 0x0360,
		0x0018, 0x0020, 0x00a8, 0x00b0, 0x05bc, 0x0028, 0x00b8, 0x00b8,
		0x00d0, 0x0030, 0x00e8, 0x00f0, 0x0038, 0x0040, 0x0048, 0x0050,
		0x00d8, 0x0058, 0x00e0, 0x00f8, 0x0060, 0x00c0, 0x04a5, 0x0068,
		0x0370, 0x04c5, 0x0100, 0x0178, 0x059c, 0x0120, 0x0368, 0x08a8,
		0x0070, 0x0070, 0x0128, 0x0108, 0x0130, 0x0138, 0x0110, 0x040d,
		0x00c8, 0x00c8, 0x0078, 0x0078, 0x0080, 0x0088, 0x0090, 0x0240,
		0x0098, 0x00a0, 0x0230, 0x0140, 0x0148, 0x0150, 0x0250, 0x0158,
		0x0160, 0x05c4, 0x05d4, 0x0698, 0x03fd, 0x05dc, 0x0388, 0x0180,
		0x07cb, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x06d9, 0x079b, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x0378, 0x08a8, 0x0415, 0x08a8, 0x08a8, 0x060c, 0x04e5,
		0x08a8, 0x0188, 0x052d, 0x08a8, 0x06e1, 0x08a8, 0x08a8, 0x08a8,
		0x05e4, 0x08a8, 0x08a8, 0x08a8, 0x0614, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x069f, 0x08a8, 0x0815, 0x08a8, 0x08a8, 0x0887, 0x08a8,
		0x08a8, 0x075f, 0x08a8, 0x0765, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x0780, 0x05a4, 0x0787, 0x05ac, 0x078e, 0x05b4, 0x0778,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x02a8, 0x08a8, 0x08a8, 0x0168, 0x08a8, 0x08a8,
		0x03f5, 0x0795, 0x0170, 0x0118, 0x0190, 0x0198, 0x0248, 0x0545,
		0x08a8, 0x08a8, 0x05ec, 0x07db, 0x08a8, 0x0825, 0x08a8, 0x08a8,
		0x058d, 0x08a8, 0x0238, 0x01a0, 0x01a8, 0x01b0, 0x02b0, 0x0390,
		0x01b8, 0x01c0, 0x06b5, 0x0425, 0x0405, 0x01c8, 0x01d0, 0x01d8,
		0x04cd, 0x06ca, 0x062c, 0x04ed, 0x08a8, 0x084d, 0x086c, 0x07e3,
		0x08a8, 0x076b, 0x0445, 0x0258, 0x06f7, 0x0260, 0x0435, 0x0268,
		0x08a8, 0x0585, 0x07a7, 0x03df, 0x01e0, 0x01e8, 0x0485, 0x08a8,
		0x045d, 0x01f0, 0x0535, 0x06f1, 0x06e9, 0x08a8, 0x061c, 0x07eb,
		0x04d5, 0x04dd, 0x08a8, 0x054d, 0x0624, 0x0270, 0x08a8, 0x0278,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x0727, 0x08a8, 0x06ff, 0x08a8, 0x08a8, 0x088f, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x0841,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x082c, 0x089f,
		0x08a8, 0x08a8, 0x02f0, 0x08a8, 0x08a8, 0x02f8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x04ad, 0x0300, 0x01f8, 0x0200, 0x03b0, 0x0465,
		0x08a8, 0x08a8, 0x05f4, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x0594, 0x08a8, 0x03e7, 0x0208, 0x0210, 0x0218, 0x03ee, 0x0398,
		0x07d3, 0x06af, 0x03b8, 0x02b8, 0x0308, 0x046d, 0x0310, 0x0318,
		0x0280, 0x0320, 0x043d, 0x042d, 0x03d7, 0x0803, 0x02e0, 0x02c0,
		0x085c, 0x041d, 0x044d, 0x0288, 0x0455, 0x0290, 0x0565, 0x0298,
		0x06a7, 0x0475, 0x07ad, 0x0495, 0x0220, 0x0228, 0x048d, 0x08a8,
		0x047d, 0x0505, 0x053d, 0x03c0, 0x03a0, 0x081d, 0x08a8, 0x03c8,
		0x06bd, 0x08a8, 0x02a0, 0x08a8, 0x0737, 0x08a8, 0x04f5, 0x08a8,
		0x08a8, 0x055d, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x0872, 0x072f, 0x08a8, 0x0852, 0x08a8, 0x08a8, 0x0897, 0x08a8,
		0x0644, 0x064c, 0x0654, 0x065c, 0x050d, 0x0515, 0x0664, 0x05cc,
		0x0330, 0x0330, 0x08a8, 0x08a8, 0x05fc, 0x07b4, 0x08a8, 0x08a8,
		0x051d, 0x0604, 0x08a8, 0x08a8, 0x0847, 0x0757, 0x08a8, 0x08a8,
		0x080b, 0x08a8, 0x066c, 0x08a8, 0x08a8, 0x08a8, 0x0380, 0x0525,
		0x08a8, 0x08a8, 0x0674, 0x04fd, 0x08a8, 0x049d, 0x074f, 0x03a8,
		0x08a8, 0x08a8, 0x087f, 0x02e8, 0x08a8, 0x0328, 0x056d, 0x03d0,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x0857, 0x08a8, 0x08a8, 0x0772, 0x08a8, 0x08a8,
		0x07a1, 0x0555, 0x0717, 0x08a8, 0x07f3, 0x07fb, 0x08a8, 0x08a8,
		0x0813, 0x08a8, 0x0690, 0x02c8, 0x0707, 0x02d0, 0x070f, 0x02d8,
		0x08a8, 0x08a8, 0x071f, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x0833, 0x08a7,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x0680, 0x073f, 0x0688, 0x0747, 0x06c3, 0x08a8, 0x083a, 0x08a8,
		0x0634, 0x0575, 0x08a8, 0x08a8, 0x08a8, 0x057d, 0x08a8, 0x08a8,
		0x07bb, 0x08a8, 0x0878, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x063c, 0x08a8, 0x0338, 0x067c, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x04b5, 0x0861, 0x04bd, 0x0866, 0x06d1, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x07c3, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8,
		0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8, 0x08a8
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
		0x00, 0x1d, 0x1e, 0x1e, 0x1c, 0x1d, 0x03, 0x1d, 0x1c, 0x03, 0x05,
		0x1d, 0x1e, 0x1e, 0x10, 0x1d, 0x1b, 0x1a, 0x1b, 0x1d, 0x1d, 0x00,
		0x1c, 0x1a, 0x1c, 0x1d, 0x16, 0x1c, 0x1c, 0x1c, 0x1e, 0x1d, 0x1c,
		0x04, 0x1b, 0x00, 0x1d, 0x03, 0x1c, 0x1d, 0x1d, 0x1e, 0x1c, 0x1c,
		0x1d, 0x1d, 0x1d, 0x1d, 0x00, 0x1c, 0x1b, 0x1c, 0x1d, 0x1b, 0x1c,
		0x1c, 0x17, 0x1d, 0x1d, 0x1b, 0x1c, 0x1c, 0x1c, 0x1c, 0x1d, 0x1c,
		0x1b, 0x1e, 0x1e, 0x1b, 0x1c, 0x1c
	},
	/* vp: validity classes: record for mod != 3, record for mod == 3 */
	{
		0x00, 0x00, 0x01, 0x01, 0x02, 0x02, 0x01, 0x03, 0x04, 0x04, 0x05,
		0x05, 0x06, 0x06, 0x00, 0x03, 0x07, 0x07, 0x08, 0x08, 0x09, 0x09,
		0x0a, 0x0a, 0x0b, 0x00, 0x00, 0x0a, 0x0b, 0x0a, 0x0c, 0x0c, 0x0d,
		0x0d, 0x0e, 0x0e, 0x0b, 0x04, 0x0b, 0x0f, 0x10, 0x03, 0x11, 0x03,
		0x11, 0x00, 0x12, 0x03, 0x13, 0x03, 0x13, 0x14, 0x13, 0x13, 0x0b,
		0x15, 0x0b, 0x16, 0x0b, 0x17, 0x0b, 0x18, 0x0b, 0x19, 0x05, 0x03,
		0x04, 0x03, 0x09, 0x03, 0x1a, 0x1a, 0x1b, 0x1b, 0x1c, 0x1c, 0x0b,
		0x10, 0x0b, 0x11, 0x10, 0x10, 0x17, 0x17, 0x11, 0x11, 0x17, 0x03,
		0x0f, 0x03, 0x1d, 0x1d, 0x1e, 0x03, 0x0b, 0x1f, 0x20, 0x1d, 0x21,
		0x03, 0x22, 0x03, 0x0b, 0x22, 0x23, 0x03, 0x24, 0x25, 0x26, 0x27,
		0x28, 0x03, 0x29, 0x2a, 0x2b, 0x2b, 0x1f, 0x2c, 0x24, 0x24, 0x25,
		0x25, 0x2d, 0x2d, 0x2e, 0x2d, 0x23, 0x23, 0x2f, 0x2f, 0x2b, 0x1d,
		0x30, 0x30, 0x31, 0x32, 0x31, 0x03, 0x0b, 0x32, 0x2e, 0x2e, 0x33,
		0x34, 0x22, 0x22, 0x0b, 0x23, 0x1d, 0x2b, 0x1d, 0x03, 0x35, 0x03,
		0x0b, 0x28, 0x0b, 0x36, 0x37, 0x03, 0x0b, 0x38, 0x1f, 0x1f, 0x39,
		0x03, 0x3a, 0x30, 0x0b, 0x1d, 0x0b, 0x3b, 0x3c, 0x03, 0x1f, 0x03,
		0x3d, 0x03, 0x3e, 0x2b, 0x3f, 0x03, 0x40, 0x41, 0x3f, 0x42, 0x0b,
		0x43, 0x39, 0x39, 0x44, 0x35, 0x20, 0x2b, 0x45, 0x45, 0x46, 0x20,
		0x21, 0x21, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x03, 0x0b,
		0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x0b, 0x52,
		0x29, 0x29, 0x28, 0x28, 0x3b, 0x03, 0x57, 0x28, 0x43, 0x43, 0x38,
		0x38, 0x0b, 0x58
	},
	/* sel: selector bytes */
	{
		0x00, 0xa8, 0xa9, 0x02, 0x03, 0xaa, 0xab, 0xac, 0x07, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x08, 0x09, 0x0a, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x0b, 0x0c, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x0d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0xad, 0x7d, 0x0f, 0x7d, 0x10, 0x11, 0x12,
		0x13, 0xad, 0xae, 0x15, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x16, 0x7d, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x07, 0x07, 0x07,
		0x07, 0x07, 0x07, 0x07, 0x08, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x0a, 0x0b,
		0x7d, 0x7d, 0x0c, 0x0d, 0x7d, 0x7d, 0x0e, 0x0f, 0x10, 0x11, 0x12,
		0x13, 0x14, 0x7d, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
		0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x00, 0x01, 0x02,
		0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x05,
		0x0d, 0x0e, 0x0f, 0x0f, 0x0f, 0x0f, 0x0c, 0x05, 0x0d, 0x0e, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x05, 0x0d, 0x0e, 0x00, 0x00, 0x00, 0x00,
		0xa0, 0xa0, 0x00, 0x00, 0x00, 0x00, 0xa1, 0xa2, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x9e, 0x9e,
		0x00, 0x00, 0x00, 0x00, 0x9f, 0x9f, 0xba, 0xbb, 0xba, 0x7d, 0xba,
		0x7d, 0xba, 0x7d, 0xba, 0x7d, 0xba, 0x7d, 0xba, 0x7d, 0xba, 0x7d,
		0x7d, 0xbc, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
		0x0d, 0x0e, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x32, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x3d, 0x7d, 0x0f, 0x10, 0x11, 0x12, 0x7d, 0x7d, 0x7d,
		0x13, 0x7d, 0x7d, 0x7d, 0x7d, 0x2d, 0x2e, 0x2f, 0x30, 0x7d, 0x7d,
		0x33, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x3e, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x14, 0x15, 0x7d, 0x7d, 0x16, 0x17, 0x18, 0x19,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x22, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x23, 0x24, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x34, 0x7d, 0x35, 0x7d,
		0x36, 0x37, 0x38, 0x39, 0x3f, 0x40, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x25, 0x26,
		0x7d, 0x7d, 0x29, 0x2a, 0x7d, 0x7d, 0x25, 0x26, 0x3a, 0x7d, 0x29,
		0x2a, 0x3b, 0x3c, 0x25, 0x26, 0x7d, 0x7d, 0x29, 0x2a, 0x41, 0x42,
		0x04, 0x04, 0x0c, 0x0d, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
		0x04, 0x04, 0x04, 0x04, 0x04, 0x08, 0x09, 0x04, 0x04, 0x11, 0x09,
		0x0c, 0x0d, 0x08, 0x09, 0x0c, 0x0d, 0x08, 0x09, 0x0c, 0x0d, 0x00,
		0x7d, 0x7d, 0x7d, 0x02, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x01, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x03,
		0x03, 0x03, 0x03, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x04, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01,
		0x7d, 0x7d, 0x02, 0x03, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x04, 0x05, 0x7d, 0x7d, 0x06, 0x07, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x02, 0x03,
		0x04, 0x05, 0x06, 0x07, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x07, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x7d, 0x00, 0x01,
		0x02, 0x03, 0x04, 0x05, 0x06, 0x7d, 0x00, 0x01, 0x02, 0x03, 0x04,
		0x05, 0x06, 0x07, 0x00, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x02, 0x03, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x02,
		0x03, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x01, 0x00, 0x01, 0x00,
		0x00, 0x00, 0x01, 0x02, 0x01, 0x02, 0x01, 0x02, 0x01, 0x00, 0x00,
		0x01, 0x01, 0x02, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02, 0x02, 0x7c,
		0x7d, 0x7c, 0x02, 0x7d, 0x00, 0x01, 0x02, 0x7d, 0x01, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x02, 0x7d, 0x03, 0x04, 0x02, 0x7d, 0x00, 0x01,
		0x00, 0x7d, 0x00, 0x7d, 0x00, 0x7d, 0x00, 0x7d, 0x00, 0x7d, 0x00,
		0x7d, 0x00, 0x7d, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x00, 0x01, 0x02,
		0x03, 0x7d, 0x04, 0x7d, 0x05, 0x06, 0x07, 0x08, 0x09, 0x8a, 0x0f,
		0x10, 0x7d, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x02, 0x03, 0x0a, 0x0b, 0x0c, 0x0d, 0x00, 0x01, 0x02, 0x03,
		0x04, 0x7d, 0x05, 0x06, 0x07, 0x08, 0x02, 0x03, 0x09, 0x0a, 0x7d,
		0x7d, 0x00, 0x01, 0x02, 0x03, 0x04, 0x92, 0x05, 0x06, 0x93, 0x94,
		0x95, 0x96, 0x04, 0x97, 0x05, 0x98, 0x9d, 0x01, 0x01, 0x01, 0x9d,
		0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
		0xa7, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0xaf, 0xb0, 0xb1, 0xb2, 0x7d, 0x7d,
		0x7d, 0xb3, 0xaf, 0x7d, 0x7d, 0xb4, 0x7d, 0x7d, 0x7d, 0xb5, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x02, 0x03,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x02, 0x03, 0x00, 0x7d, 0x04,
		0x05, 0x02, 0x7c, 0x7d, 0x7d, 0x04, 0x7c, 0x01, 0x7d, 0x7d, 0x7d,
		0x00, 0x00, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x7d,
		0x7d, 0x7d, 0x7d, 0x00, 0x00, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x01, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00,
		0x00, 0x01, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x02, 0x01, 0x01,
		0x7d, 0x7d, 0x00, 0x00, 0x01, 0x01, 0x7d, 0x7d, 0x02, 0x02, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x02, 0x03, 0x00, 0x00, 0x7d, 0x7d,
		0x01, 0x02, 0x7d, 0x7d, 0x7d, 0x7d, 0x03, 0x03, 0x7d, 0x7d, 0x04,
		0x05, 0x00, 0x01, 0x7d, 0x7d, 0x02, 0x02, 0x7d, 0x7d, 0x7d, 0x7d,
		0x03, 0x7d, 0x7d, 0x7d, 0x04, 0x04, 0x00, 0x01, 0x7d, 0x7d, 0x02,
		0x02, 0x7d, 0x7d, 0x7d, 0x7d, 0x03, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x00, 0x00, 0x01, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x00,
		0x02, 0x03, 0x03, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0xcc, 0x7d, 0x7d, 0x7d, 0x00,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x7d,
		0x00, 0x7d, 0x7d, 0x7d, 0x99, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x99, 0x7d, 0x7d, 0x7d, 0x99, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x00, 0x7d, 0x01, 0x02, 0x03, 0x04, 0x7d, 0x7d, 0x00, 0x7d, 0x01,
		0x7d, 0x03, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x01, 0x01, 0x01,
		0x01, 0x05, 0x05, 0x05, 0x05, 0x09, 0x09, 0x09, 0x09, 0x0c, 0x7d,
		0x7d, 0x7d, 0x03, 0x03, 0x03, 0x03, 0x07, 0x07, 0x07, 0x07, 0x0b,
		0x7d, 0x7d, 0x7d, 0x0f, 0x0f, 0x0f, 0x0f, 0x00, 0x00, 0x00, 0x00,
		0x04, 0x04, 0x04, 0x04, 0x08, 0x08, 0x08, 0x08, 0x0c, 0x7d, 0x7d,
		0x7d, 0x02, 0x01, 0x7e, 0x01, 0x03, 0x03, 0x7e, 0x03, 0x04, 0x04,
		0x7e, 0x7e, 0x05, 0x05, 0x7e, 0x7e, 0x02, 0x01, 0x7e, 0x01, 0x03,
		0x03, 0x7e, 0x03, 0x04, 0x01, 0x7e, 0x01, 0x05, 0x05, 0x7e, 0x7e,
		0x00, 0x01, 0x03, 0x01, 0x03, 0x01, 0x03, 0x01, 0x03, 0x01, 0x03,
		0x01, 0x03, 0x01, 0x03, 0x01, 0x04, 0x04, 0x0a, 0x0b, 0x04, 0x04,
		0x0e, 0x0f, 0x04, 0x04, 0x13, 0x14, 0x04, 0x04, 0x0e, 0x0f, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x02, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x00, 0x01, 0x02, 0x03, 0x02, 0x03,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x00, 0x7d, 0x7d, 0x7d, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x01, 0x7d, 0x02, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x01, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x01, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x00, 0x7d, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00,
		0x7d, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x00, 0x01, 0x02, 0x7d, 0x03, 0x7d, 0x04, 0x7d, 0x05, 0x06, 0x7d,
		0x7d, 0x07, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x01, 0x02, 0x00, 0x7d, 0x7d, 0x7d, 0x7d, 0x03, 0x01, 0x00,
		0x7d, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x7d,
		0x03, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x7d, 0x01, 0x7d, 0x7d,
		0x7d, 0x02, 0x7d, 0x00, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x00, 0x01, 0x7d, 0x7d, 0x00, 0x01, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x02, 0x7d, 0x7d, 0x7d, 0x03, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x01, 0x7d, 0x02,
		0x7d, 0x7d, 0x7d, 0x03, 0x7d, 0x04, 0x7d, 0x00, 0x00, 0x00, 0x01,
		0x00, 0x7e, 0x00, 0x7e, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x7c, 0x7c,
		0x7c, 0x00, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x82, 0x85, 0x85,
		0x86, 0x87, 0x88, 0x88, 0x89, 0x89, 0x8b, 0x8b, 0x8c, 0x8c, 0x8d,
		0x8d, 0x8e, 0x8f, 0x90, 0x85, 0x8c, 0x8c, 0x8d, 0x8d, 0x89, 0x89,
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x91, 0x7d, 0x00, 0x01, 0x02,
		0x7d, 0x03, 0x03, 0x04, 0x04, 0x00, 0x01, 0x02, 0x7d, 0x03, 0x03,
		0x7d, 0x7d, 0xa3, 0x7d, 0xa3, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d,
		0x7d, 0xa4, 0xa4, 0x7d, 0x7d, 0x7d, 0x7d, 0xa6, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x00, 0x01, 0x02, 0x7d,
		0x7d, 0x00, 0x01, 0x02, 0x7d, 0x03, 0x01, 0x02, 0x7d, 0xb6, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x00, 0x01, 0x01, 0x02,
		0x03, 0x04, 0x05, 0x00, 0x01, 0x7d, 0x7d, 0x02, 0x7d, 0x7d, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0xb8, 0x7d, 0xb8, 0xc0, 0xc0, 0x7d,
		0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x7d, 0x7d, 0x01,
		0x7d, 0x7d, 0x00, 0x7d, 0x01, 0x7d, 0x7d, 0x02, 0x7d, 0x03, 0x00,
		0x01, 0x02, 0x7d, 0x03, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x02,
		0x7d, 0x03, 0x04, 0x05, 0x7d, 0x00, 0x01, 0x02, 0x7d, 0x7d, 0x01,
		0x02, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0xc4, 0x7d, 0xc4, 0x00, 0x01,
		0x02, 0x03, 0x04, 0x05, 0x02, 0x03, 0x00, 0x01, 0x7d, 0x02, 0x7d,
		0x7d, 0x7d, 0x03, 0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x01, 0x02, 0x03,
		0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x01, 0x7d, 0x7d, 0x7d, 0x00, 0x01,
		0x7d, 0x7d, 0x02, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x7d, 0x7d, 0x00,
		0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x01, 0x02, 0x7d, 0x7d,
		0x00, 0x01, 0x7d, 0x7d, 0x00, 0x02, 0x7d, 0x7d, 0x7d, 0xc6, 0xc6,
		0xc6, 0xc6, 0xc6, 0xc6, 0xc8, 0x7d, 0x7d, 0x7d, 0xc9, 0xc9, 0xc9,
		0xc9, 0x7d, 0x7d, 0x00, 0x01, 0x7d, 0x02, 0x7d, 0x7d, 0x00, 0x7d,
		0x01, 0x02, 0x03, 0x7d, 0x04, 0x05, 0x00, 0x01, 0x02, 0x03, 0x7d,
		0x04, 0x7d, 0x7d, 0x00, 0x01, 0x7d, 0x02, 0x7d, 0x7d, 0x7d, 0x7d,
		0x00, 0x01, 0x7d, 0x02, 0x7d, 0x03, 0x7d, 0x7d, 0x00, 0x01, 0x7d,
		0x7d, 0x7d, 0x02, 0x7d, 0x7d, 0x00, 0x7d, 0x01, 0x02, 0x7d, 0x7d,
		0x7d, 0x7d, 0x00, 0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x00, 0x7d, 0xcf,
		0xd0, 0xd1, 0x7d, 0x04, 0x00, 0xd1, 0x7d, 0xd2, 0xd2, 0x7d, 0x7d,
		0xd3, 0xd3, 0xd3, 0xd3, 0x99, 0x7d, 0x7d, 0x7d, 0x99, 0x7d, 0x99,
		0x7d, 0xd7, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0x7d, 0xd8, 0x7d,
		0x7d, 0xd9, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x02, 0x7d, 0x7d,
		0x7d, 0x02, 0x7d, 0x7d, 0x00, 0x7d, 0x01, 0x7d, 0x7d, 0x7d, 0x02,
		0x7d, 0x00, 0x01, 0x7d, 0x7d, 0x7d, 0x01, 0x7d, 0x01, 0x00, 0x7c,
		0x7c, 0x02, 0x02, 0x7c, 0x7c, 0x00, 0x7d, 0x01, 0x02, 0x03, 0x04,
		0x05, 0x06, 0x02, 0x06, 0x10, 0x06, 0x12, 0x06, 0x12, 0x06, 0x00,
		0x7d, 0x04, 0x05, 0x02, 0x03, 0x01, 0x7d, 0x7d, 0x00, 0x7d, 0x00,
		0x7d, 0x0c, 0x7d, 0x0c, 0x7d, 0x01, 0x7d, 0x7d, 0x7d, 0x0d, 0x7d,
		0x7d, 0x02, 0x03, 0x7d, 0x7d, 0x0e, 0x0f, 0x7d, 0x7d, 0x7d, 0x7d,
		0x00, 0x01, 0x00, 0x01, 0x7d, 0x7d, 0x7d, 0x01, 0x02, 0x7d, 0x7d,
		0x04, 0x7d, 0x7d, 0x7d, 0x7d, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01,
		0x7d, 0x7d, 0x7d, 0x00, 0x7d, 0x00, 0x7d, 0x7d, 0x00, 0x01, 0x7d,
		0x7d, 0x00, 0x01, 0x00, 0x01, 0x80, 0x81, 0x80, 0x81, 0x83, 0x83,
		0x84, 0x84, 0x99, 0x08, 0x09, 0x08, 0x00, 0xa5, 0x7d, 0x02, 0x00,
		0x00, 0x7d, 0x01, 0x7d, 0x7d, 0xb7, 0x7d, 0x7d, 0xb9, 0x7d, 0x7d,
		0xbd, 0x7d, 0x7d, 0x7d, 0xbe, 0x7d, 0x7d, 0x7d, 0xbf, 0x7d, 0x7d,
		0x7d, 0xc1, 0x7d, 0x7d, 0x7d, 0xc2, 0x7d, 0x7d, 0x7d, 0x7d, 0xc3,
		0x7d, 0x7d, 0x7d, 0xc5, 0x7d, 0x7d, 0xc7, 0x7d, 0x7d, 0x7d, 0xca,
		0x7d, 0xcb, 0xcb, 0x7d, 0xcd, 0x7d, 0x7d, 0x7d, 0xce, 0x7d, 0x7d,
		0xd4, 0x7d, 0x7d, 0x7d, 0xd4, 0xd4, 0x7d, 0x7d, 0xd5, 0x7d, 0x7d,
		0x7d, 0x00, 0x00, 0x01, 0x7d, 0xd6, 0x7d, 0x7d, 0x7d, 0xd6, 0xd6,
		0x7d, 0x7d, 0xc5, 0x7d, 0x7d, 0x7d, 0xda, 0x7d, 0x7d, 0x7d, 0xdb,
		0x7d, 0x7d, 0x7d, 0xdc, 0x7d, 0x7d, 0x7d, 0xb9, 0x7d, 0x7d, 0x7d,
		0x00, 0x04, 0x08, 0x7d, 0x01, 0x05, 0x09, 0x7d, 0x02, 0x06, 0x0a,
		0x7d, 0x03, 0x07, 0x0b, 0x7d, 0x00, 0x04, 0x08, 0x0c, 0x01, 0x05,
		0x09, 0x0d, 0x02, 0x06, 0x0a, 0x0e, 0x03, 0x07, 0x7d, 0x0f, 0x7d,
		0x7d, 0x7d, 0x06, 0x7d, 0x7d, 0x31, 0x7d, 0x0e, 0x0e, 0x7d, 0x7d,
		0x04, 0x05, 0x08, 0x7d, 0x06, 0x07, 0x06, 0x07, 0x09, 0x7d, 0x7d,
		0x7d, 0x9a, 0x9b, 0x9a, 0x9c, 0x00, 0x17, 0x01, 0x18, 0x04, 0x19,
		0x05, 0x1a, 0x06, 0x1b, 0x14, 0x1c
	}
};

/* table access: the only code that knows the layout */
/* entry i of a member of w-bit entries packed from bit 0 upwards */
#define DZ__T_BITS(m, w, i) \
	((DZ__LD32(DZ__TAB.m + (((i) * (w)) >> 3)) >> (((i) * (w)) & 7)) & ((1u << (w)) - 1))
/* length tier: plain indexing */
#define DZ__T_LT(row, op)    ((dz_u32)DZ__TAB.lt[((row) << 8) + (op)])
#define DZ__T_MRM(i)         ((dz_u32)DZ__TAB.mrm[i])
/* bytes of immediate class c in size state s; on 64-bit hosts one load
 * that does not wait for c */
#ifndef DZ__X32
#define DZ__T_IMMK(s, c) \
	((dz_u32)(((dz_u64)DZ__TAB.imm_k[2 * (s)] | (dz_u64)DZ__TAB.imm_k[2 * (s) + 1] << 32) \
	          >> ((c) << 2)) & 15)
#else
#define DZ__T_IMMK(s, c)     ((DZ__TAB.imm_k[2 * (s) + ((c) >> 3)] >> (((c) & 7) << 2)) & 15)
#endif
#define DZ__T_PFX_SET(c)     ((dz_u32)DZ__TAB.pfx_set[c])
#define DZ__T_PFX_CLR(c)     ((dz_u32)DZ__TAB.pfx_clr[c])
/* per space << 4 | map: shape code, root row */
#define DZ__T_SM_SHAPE(i)    ((dz_u32)DZ__TAB.sm[i] & 0xff)
#define DZ__T_SM_ROOT(i)     ((dz_u32)DZ__TAB.sm[i] >> 8)
/* root entry of opcode op in root row r: first row | shape << DZ__ROOT_SHAPE */
#define DZ__T_ROOT(r, op) \
	(DZ__TAB.root[DZ__TAB.rix[((r) << 5) + ((op) >> 3)] + ((op) & 7)])
/* shape s: recipe | sel offset << DZ__RCP_BITS */
#define DZ__T_SHP(s)         ((dz_u32)DZ__TAB.shp[s])
#define DZ__T_RCP_MASK(r)    (DZ__TAB.rcp[2 * (r)])
#define DZ__T_RCP_MUL(r)     (DZ__TAB.rcp[2 * (r) + 1])
#define DZ__T_RCP_SH(r)      ((dz_u32)DZ__TAB.rsh[r])
#define DZ__T_SEL(i)         ((dz_u32)DZ__TAB.sel[i])
/* row f: mnemonic base id, class word, validity record (register
 * form: m = 1); one 64-bit load serves all three */
#define DZ__T_ROW_MN(f)      ((dz_u32)DZ__TAB.row[f] & 0x7ff)
#define DZ__T_ROW_CW(f)      ((dz_u32)(DZ__TAB.row[f] >> 0x20))
#define DZ__T_ROW_REC(f, m) \
	(((dz_u32)DZ__TAB.row[f] >> (DZ__ROW_REC0 + (DZ__ROW_REC1 - DZ__ROW_REC0) * (m))) & 0x7f)
#define DZ__T_RV_MASK(i)     (DZ__TAB.rv[2 * (i)])
#define DZ__T_RV_VAL(i)      (DZ__TAB.rv[2 * (i) + 1])
/* log2 operand-size bytes of policy p in state s */
#define DZ__T_OSZ(p, s)      (((dz_u32)DZ__TAB.osz[p] >> ((s) << 1)) & 3)
/* disp8 tuple t: log2 N of field k (L'L 0..2, 3 = broadcast), flags */
#define DZ__T_D8(t, k)       (((dz_u32)DZ__TAB.d8[t] >> ((k) * 3)) & 7)
#define DZ__T_D8_BCST(t)     (((dz_u32)DZ__TAB.d8[t] >> 13) & 1)
#define DZ__T_D8_W(t)        (((dz_u32)DZ__TAB.d8[t] >> 12) & 1)
/* table access: end */
/* DZ_TABLES_END */

#ifdef __cplusplus
extern "C" {
#endif

DZ_API DZ__FN dz_u32 dz_version(void)
{
	return DZ_VERSION;
}

#ifndef DZ_NO_DECODER

/* ------------------------------------------------------- private macros */

#if defined(__GNUC__) || defined(__clang__)
#define dz__likely(x)   __builtin_expect(!!(x), 1)
#define dz__unlikely(x) __builtin_expect(!!(x), 0)
#define DZ__NOINL       __attribute__((noinline))
#elif defined(_MSC_VER)
#define dz__likely(x)   (x)
#define dz__unlikely(x) (x)
#define DZ__NOINL       __declspec(noinline)
#else
#define dz__likely(x)   (x)
#define dz__unlikely(x) (x)
#define DZ__NOINL
#endif
/* DZ__NOINL keeps the stages of dz_decode in frames of their own (PLAN 4:
 * frames under 256 bytes), and the slow and failure paths out of line so
 * that the fast paths save no register for them */

/*
 * DZ__STAGE: identification and the result fill are inlined into the fast
 * path of dz_decode, which passes leg = 1 so that everything only a VEX,
 * EVEX or XOP row needs folds away (dz_sel.py asserts that legacy rows have
 * EVEX kind 0, disp8 tuple 0 and no VSIB).  The slow path calls them out of
 * line with leg = 0.  Unoptimised builds keep them out of line: inlined
 * at -O0 the frame of dz_decode would pass 256 bytes.
 */
#if (defined(__GNUC__) || defined(__clang__)) && defined(__OPTIMIZE__)
#define DZ__STAGE static inline __attribute__((always_inline))
#elif defined(__GNUC__) || defined(__clang__)
#define DZ__STAGE static DZ__NOINL
#elif defined(_MSC_VER)
#define DZ__STAGE static __forceinline
#else
#define DZ__STAGE static
#endif

/*
 * Unaligned little-endian loads and stores.  DZ__LD16 and DZ__LD32 yield a
 * dz_u32, DZ__LD64 a dz_u64.
 */
#if !defined(DZ_PORTABLE_LOADS) && (defined(__GNUC__) || defined(__clang__)) && \
    defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
struct dz__w16 { dz_u16 v; } __attribute__((packed, may_alias));
struct dz__w32 { dz_u32 v; } __attribute__((packed, may_alias));
struct dz__w64 { dz_u64 v; } __attribute__((packed, may_alias));
#define DZ__LD16(p)    ((dz_u32)((const struct dz__w16 *)(const void *)(p))->v)
#define DZ__LD32(p)    (((const struct dz__w32 *)(const void *)(p))->v)
#define DZ__LD64(p)    (((const struct dz__w64 *)(const void *)(p))->v)
#define DZ__ST16(p, x) ((void)(((struct dz__w16 *)(void *)(p))->v = (dz_u16)(x)))
#define DZ__ST32(p, x) ((void)(((struct dz__w32 *)(void *)(p))->v = (dz_u32)(x)))
#define DZ__ST64(p, x) ((void)(((struct dz__w64 *)(void *)(p))->v = (dz_u64)(x)))
#elif !defined(DZ_PORTABLE_LOADS) && defined(_MSC_VER) && \
      (defined(_M_IX86) || defined(_M_X64) || defined(_M_ARM) || defined(_M_ARM64))
#ifdef _M_IX86
#define DZ__UA
#else
#define DZ__UA __unaligned
#endif
#define DZ__LD16(p)    ((dz_u32)*(const DZ__UA dz_u16 *)(const void *)(p))
#define DZ__LD32(p)    (*(const DZ__UA dz_u32 *)(const void *)(p))
#define DZ__LD64(p)    (*(const DZ__UA dz_u64 *)(const void *)(p))
#define DZ__ST16(p, x) ((void)(*(DZ__UA dz_u16 *)(void *)(p) = (dz_u16)(x)))
#define DZ__ST32(p, x) ((void)(*(DZ__UA dz_u32 *)(void *)(p) = (dz_u32)(x)))
#define DZ__ST64(p, x) ((void)(*(DZ__UA dz_u64 *)(void *)(p) = (dz_u64)(x)))
#else
static DZ__FN dz_u32 dz__ld16(const dz_u8 *p)
{
	return p[0] | (dz_u32)p[1] << 8;
}

static DZ__FN dz_u32 dz__ld32(const dz_u8 *p)
{
	return p[0] | (dz_u32)p[1] << 8 | (dz_u32)p[2] << 16 | (dz_u32)p[3] << 24;
}

static DZ__FN dz_u64 dz__ld64(const dz_u8 *p)
{
	return dz__ld32(p) | (dz_u64)dz__ld32(p + 4) << 32;
}

static DZ__FN void dz__st16(dz_u8 *p, dz_u32 v)
{
	p[0] = (dz_u8)v;
	p[1] = (dz_u8)(v >> 8);
}

static DZ__FN void dz__st32(dz_u8 *p, dz_u32 v)
{
	p[0] = (dz_u8)v;
	p[1] = (dz_u8)(v >> 8);
	p[2] = (dz_u8)(v >> 16);
	p[3] = (dz_u8)(v >> 24);
}

static DZ__FN void dz__st64(dz_u8 *p, dz_u64 v)
{
	dz__st32(p, (dz_u32)v);
	dz__st32(p + 4, (dz_u32)(v >> 32));
}
#define DZ__LD16(p)    dz__ld16((const dz_u8 *)(const void *)(p))
#define DZ__LD32(p)    dz__ld32((const dz_u8 *)(const void *)(p))
#define DZ__LD64(p)    dz__ld64((const dz_u8 *)(const void *)(p))
#define DZ__ST16(p, x) dz__st16((dz_u8 *)(void *)(p), (dz_u32)(x))
#define DZ__ST32(p, x) dz__st32((dz_u8 *)(void *)(p), (dz_u32)(x))
#define DZ__ST64(p, x) dz__st64((dz_u8 *)(void *)(p), (dz_u64)(x))
#endif

/* mandatory prefix from insn.pfx: 0 none, 1 66, 2 F3, 3 F2 (F2 / F3 beat 66) */
#define DZ__PP(pfx) ((0xfa4u >> ((((pfx) & 1) | (((pfx) >> 2) & 6)) << 1)) & 3)

/* DZ_MAX_LEN + 4 (EVEX) + 4 (the opcode word), rounded up to whole words */
#define DZ__WIN 24

/*
 * The shape each slow kind decodes with, 6 bits per kind: ModRM only;
 * ModRM (two imm8 are added for pp = 66 / F2); ModRM + the suffix byte;
 * ModRM (dropped under DZ_F_AMD); moffs (abs64 after REX2).
 */
#define DZ__SK_SHAPE (0x10u << 6 * DZ__SK_MODRM1 | 0x10u << 6 * DZ__SK_IBIB | \
                      0x11u << 6 * DZ__SK_3DNOW | 0x10u << 6 * DZ__SK_UD0 | \
                      0x07u << 6 * DZ__SK_JMPABS)

/* the table formats this code is written against (PLAN 11.2) */
DZ__CHK(t_lt,  DZ__LT_MODRM == 0x10 && DZ__LT_PREFIX == 0x20 && DZ__LT_REX == 0x40 &&
               DZ__LT_ESC == 0x60 && DZ__LT_SPECIAL == 0x80 && DZ__LT_NONE == 0xe0 &&
               DZ__LT_ROW_MAP1 == 2 && DZ__LT_ROW_M64 == 1 && DZ__ESC_0F3A == DZ__ESC_0F38 + 1);
DZ__CHK(t_sk,  DZ__SK_MODRM1 < 5 && DZ__SK_IBIB < 5 && DZ__SK_3DNOW < 5 &&
               DZ__SK_UD0 < 5 && DZ__SK_JMPABS == 4);
DZ__CHK(t_err, DZ__ROW_UD_OPCODE == DZ_ERR_UD_OPCODE && DZ__ROW_UD_MODE == DZ_ERR_UD_MODE &&
               DZ__ROW_UD_FILTER == DZ_ERR_UD_FILTER && DZ__ROW_UD_FEATURE == DZ_ERR_UD_FEATURE &&
               DZ_ERR_UD_MODE == DZ_ERR_UD_OPCODE + 1 && DZ__ROW_BIAS == 8);
DZ__CHK(t_row, DZ__SEL_ERR == 0x78 && DZ__SEL_LINK == 0x80);
DZ__CHK(t_fw,  DZ__FW_RM0 == 0 && DZ__FW_REG0 == 3 && DZ__FW_MOD3 == 6 && DZ__FW_A67 == 7 &&
               DZ__FW_MODE0 == 8 && DZ__FW_EA16 == 10 && DZ__FW_EA64 == 11 &&
               DZ__FW_P66 == 12 && DZ__FW_F2 == 13 && DZ__FW_F3 == 14 && DZ__FW_REX2 == 15 &&
               DZ__FW_PP0 == 16 && DZ__FW_B3 == 18 && DZ__FW_B4 == 19 && DZ__FW_W == 23);
DZ__CHK(t_fwv, DZ__FW_V_NO_APX == 12 && DZ__FW_V_AAANZ == 13 && DZ__FW_V_EVL3 == 14 &&
               DZ__FW_EXT_MASK == 0xff870000u && DZ__FW_FLAG_SHIFT == 14);
DZ__CHK(t_flg, DZ_F_NO_HINTS >> 1 == DZ_F_NO_CET && DZ_F_NO_HINTS >> 3 == DZ_F_MPX &&
               DZ_F_AMD == 0x100 && DZ_F_NO_APX == 0x2000 && DZ_PFX_REX == 0x100 &&
               DZ_PFX_REX2 == 0x200);

/* ------------------------------------------------------------- window */

/*
 * PLAN 7.1: fewer than DZ__WIN readable bytes are gathered into a zeroed
 * window with overlapping fixed-width copies.  Nothing at or beyond p + n is
 * read; a result that needed such a byte comes out longer than n and is
 * reported as DZ_E_TRUNC by the caller.  1 <= n < DZ__WIN.
 */
static DZ__NOINL DZ__FN void dz__win_fill(dz_u8 *w, const dz_u8 *p, dz_usize n)
{
	DZ__ST64(w, 0);
	DZ__ST64(w + 8, 0);
	DZ__ST64(w + 16, 0);
	if (n >= 16) {
		DZ__ST64(w, DZ__LD64(p));
		DZ__ST64(w + 8, DZ__LD64(p + 8));
		DZ__ST64(w + n - 8, DZ__LD64(p + n - 8));
	} else if (n >= 8) {
		DZ__ST64(w, DZ__LD64(p));
		DZ__ST64(w + n - 8, DZ__LD64(p + n - 8));
	} else if (n >= 4) {
		DZ__ST32(w, DZ__LD32(p));
		DZ__ST32(w + n - 4, DZ__LD32(p + n - 4));
	} else if (n >= 2) {
		DZ__ST16(w, DZ__LD16(p));
		DZ__ST16(w + n - 2, DZ__LD16(p + n - 2));
	} else {
		w[0] = p[0];
	}
}

/* ------------------------------------------------------------ length */

/*
 * The front end of PLAN 7.2 over the 8 bytes at p: at most one of
 * 64 65 66 F0 F2 F3, then REX (64-bit mode), then 0F, then the opcode.
 * Both places REX can be at and all three places 0F can be at are tested
 * side by side and the answer is picked with masks, which keeps the chain
 * from the load to the length short; the shape and the mrm entry are then
 * one load each.
 *   pf            1 when byte 0 is one of the six prefixes.  t = b0 - F0 and
 *                 mask 0xD pick F0, F2, F3 and leave F1 (INT1) alone
 *   r0, r1        REX at byte 0 / byte 1: only 40..4F set bit 31 of
 *                 (b ^ 0x40) - 0x10
 *   f0, f1        0F follows: without / with the prefix
 *   rex, esc, sk  REX present, 0F present, offset of the opcode
 *   rb            the REX byte, 0 without one
 *   x             opcode | modrm << 8 | sib << 16
 *   la            the opcode's shape byte: lt row m64, or the map 1 row
 *                 (row 2) after 0F
 *   mi            the mrm entry of the byte after the opcode
 */
#define DZ__HEAD_SEL do { \
	t   = b0 - 0xf0; \
	pf  = (dz_u32)((b0 - 0x64) < 3) | ((dz_u32)(t < 4) & (0xdu >> (t & 3))); \
	r0  = (((b0 ^ 0x40) - 0x10) >> 31) & m64; \
	r1  = (((b1 ^ 0x40) - 0x10) >> 31) & m64; \
	t   = (dz_u32)(b1 == 0x0f); \
	f0  = (dz_u32)(b0 == 0x0f); \
	f0 ^= (f0 ^ t) & (0u - r0); \
	f1  = (dz_u32)(b2 == 0x0f); \
	f1  = t ^ ((t ^ f1) & (0u - r1)); \
	t   = 0u - pf; \
	rex = r0 ^ ((r0 ^ r1) & t); \
	esc = f0 ^ ((f0 ^ f1) & t); \
	sk  = (r0 + f0) ^ (((r0 + f0) ^ (1 + r1 + f1)) & t); \
	rb  = (b0 ^ ((b0 ^ b1) & t)) & (0u - rex); \
} while (0)
#define DZ__HEAD_TAB do { \
	la  = DZ__T_LT((m64 & (esc ^ 1)) + (esc << 1), x & 0xff); \
	mi  = DZ__T_MRM(a16 + (((x >> 11) & 0x18) | ((x >> 8) & 7))); \
} while (0)
#ifndef DZ__X32
#define DZ__HEAD(p) do { \
	w   = DZ__LD64(p); \
	b0  = (dz_u32)w & 0xff; \
	b1  = (dz_u32)(w >> 8) & 0xff; \
	b2  = (dz_u32)(w >> 16) & 0xff; \
	DZ__HEAD_SEL; \
	x   = (dz_u32)(w >> (sk << 3)); \
	DZ__HEAD_TAB; \
} while (0)
#else
#define DZ__HEAD(p) do { \
	b0  = (p)[0]; \
	b1  = (p)[1]; \
	b2  = (p)[2]; \
	DZ__HEAD_SEL; \
	x   = DZ__LD32((p) + sk); \
	DZ__HEAD_TAB; \
} while (0)
#endif

/* what the front end hands to the stages of dz_decode */
struct dz__st {
	dz_u32 e;       /* insn.ext; dz__ident adds the legacy map and pp bits */
	dz_u32 x;       /* the dz_u32 at the opcode byte */
	dz_u32 c;       /* class word, 0 for an error row */
	dz_u16 pfx;     /* insn.pfx */
	dz_u16 row;     /* row id; below DZ__ROW_BIAS a DZ_ERR_* value */
	dz_u16 w;       /* mnemonic base id of the row, 0 for an error row */
	dz_u8  i;       /* offset of the opcode byte */
	dz_u8  smi;     /* encoding space << 4 | opcode map (insn.enc) */
	dz_u8  la;      /* shape: [3:0] immediate class, [4] has ModRM */
	dz_u8  mi;      /* mrm entry (mod 3 when mod is ignored) */
	dz_u8  il;      /* immediate bytes */
	dz_u8  n;       /* length */
	dz_u8  op;      /* opcode byte; 3DNow!: the suffix byte */
	dz_u8  err;     /* DZ_ERR_* when the parser's result is negative */
};

/* shape byte of opcode op in (space, map) smi; never legacy map 0 */
static DZ__FN dz_u32 dz__shape(dz_u32 smi, dz_u32 op)
{
	dz_u32 c = DZ__T_SM_SHAPE(smi & 63);
	dz_u32 r = c - DZ__SM_ROW;

	return r < 0x60 ? DZ__T_LT(r, op) : c;
}

/*
 * PLAN 7.3: the general parser.  p has DZ__WIN readable bytes (zero beyond
 * avail).  Returns the length or DZ_E_*, and fills *st.
 */
static DZ__NOINL DZ__FN int dz__parse(struct dz__st *st, const dz_u8 *p, dz_usize avail, dz_u32 mode)
{
	dz_u32 m64 = (mode >> 1) & 1;
	dz_u32 i = 0, pfx = 0, rex = 0, e = 0, smi = 0, sk = 0xff;
	dz_u32 err = DZ_ERR_UD_OPCODE, used;
	dz_u32 la, b, c, v, t, x, a67, a16, mi, ml, ic, ks, il, n;

	/* dz:loop prefix_scan */
	for (;;) {
		if (i >= DZ_MAX_LEN)
			goto too_long;
		b = p[i];
		la = DZ__T_LT(m64, b);
		c = la >> 5;
		if (c - 1 > 1)                  /* neither legacy prefix (1) nor REX (2) */
			break;
		rex = b;                        /* a REX counts only right before the opcode */
		if (c == 1) {
			c = (la & 31) + 11 * m64;
			pfx = (pfx & ~DZ__T_PFX_CLR(c)) | DZ__T_PFX_SET(c);
			rex = 0;
		}
		i++;
	}
	if ((la >> 5) == 3) {
		c = la & 31;
		v = DZ__LD32(p + i);
		b = (v >> 8) & 0xff;            /* the byte after the escape */
		if (c == DZ__ESC_0F) {
			i++;
			la = DZ__T_LT(DZ__LT_ROW_MAP1, b);
			smi = 1;
			if ((la >> 5) == 3) {       /* 0F 38, 0F 3A */
				smi = 2 + ((la - DZ__ESC_0F38) & 1);
				i++;
				la = dz__shape(smi, (v >> 16) & 0xff);
			}
		} else if (c == DZ__ESC_D5) {       /* REX2: M0 R4 X4 B4 W R3 X3 B3 */
			used = i + 1;
			if (rex)
				goto bad;
			err = DZ_ERR_UD_FEATURE;
			if (mode & DZ_F_NO_APX)
				goto bad;
			err = DZ_ERR_UD_OPCODE;
			/* B3 X3 R3 -> 13..15 and X4 -> 18 share one shift; W -> 23;
			 * B4 -> 11 and R4 -> 12 by one multiply (0xc0 = 1 << 7 | 1 << 6);
			 * M0 -> 8 */
			e = (b & 0x27) << 13 | (b & 8) << 20 | (((b & 0x50) * 0xc0) & 0x1800) |
			    (b & 0x80) << 1;
			smi = b >> 7;
			pfx |= DZ_PFX_REX2;
			i += 2;
			used = i + 1;
			la = DZ__T_LT(DZ__LT_ROW_M64 + smi, (v >> 16) & 0xff);
			if (la == (DZ__LT_ESC | DZ__ESC_8F))
				la = DZ__LT_ESC_LEGACY;         /* POP */
			else if ((la >> 5) - 1 < 3 || la == (DZ__LT_SPECIAL | DZ__SK_3DNOW))
				goto bad;                       /* prefix, REX or escape */
		} else {
			/* 8F is XOP when map >= 8; C4 C5 62 outside 64-bit mode need mod = 3 */
			t = c == DZ__ESC_8F ? (dz_u32)((b & 0x1f) >= 8)
			                    : (m64 | (dz_u32)((v & 0xc000) == 0xc000));
			la = DZ__LT_ESC_LEGACY;
			if (t) {
				used = i + 1 + (dz_u32)(c == DZ__ESC_8F);
				if (rex)
					goto bad;
				if (c == DZ__ESC_62) {
					/* un-invert R3 X3 B3 R4, vvvv and U (-> X4), V4 */
					e = (v ^ 0x087cf000) & 0xffffff00;
					t = (e >> 8) & 7;
					smi = DZ_ENC_EVEX << 4;
					pfx |= DZ_PFX_EVEX;
					i += 4;
				} else {
					i += 3;
					if (c == DZ__ESC_C5) {  /* as C4 with R from bit 7, X = B = 1, map 1 */
						v = 0xc4 | ((b & 0x80) | 0x61) << 8 | (b & 0x7f) << 16;
						i--;
					}
					v = (v ^ 0x0078e000) & 0xffffff;
					t = (v >> 8) & 31;
					/* R X B vvvv W pp sit at their EVEX places; L moves 18 -> 29 */
					e = (v & 0x00fbe000) | ((v >> 18) & 1) << 29 | (t & 7) << 8;
					smi = DZ_ENC_VEX << 4;
					pfx |= DZ_PFX_VEX;
					if (c == DZ__ESC_8F) {
						smi = DZ_ENC_XOP << 4;
						pfx ^= DZ_PFX_VEX | DZ_PFX_XOP;
					}
				}
				/* outside 64-bit mode: no B3 B4 R4 vvvv[3] (XOP: R3 X3 B3 vvvv[3]) */
				if (!m64)
					e &= ~(c == DZ__ESC_8F ? 0x0040e000u : 0x00403800u);
				used = i + 1;
				if (t > 15)
					goto bad;
				smi |= t;
				la = dz__shape(smi, p[i]);
			}
		}
	}
	if (rex) {                              /* legacy opcodes only */
		e |= (rex & 7) << 13 | (rex & 8) << 20;
		pfx |= DZ_PFX_REX;
	}
	if (la >= 0x20) {
		sk = la & 31;
		used = i + 1;
		err = DZ_ERR_UD_OPCODE + (dz_u32)(la == (DZ__LT_NONE | DZ__NONE_MODE));
		if ((la >> 5) != 4 || sk > DZ__SK_JMPABS)
			goto bad;
		t = DZ__PP(pfx);
		la = (DZ__SK_SHAPE >> (sk * 6)) & 0x3f;
		la |= 0x0a & (0u - ((dz_u32)(sk == DZ__SK_IBIB) & (0xau >> t)));
		la &= ~(0x10 & (0u - ((dz_u32)(sk == DZ__SK_UD0) & (mode >> 8))));
		la ^= 0x0c & (0u - ((dz_u32)(sk == DZ__SK_JMPABS) & (pfx >> 9)));
		smi |= 15 & (0u - (dz_u32)(sk == DZ__SK_3DNOW));
	}
	x   = DZ__LD32(p + i);
	a67 = (pfx >> 1) & 1;
	a16 = ((dz_u32)((mode & 3) == 0) ^ a67) & (m64 ^ 1);
	/* mod ignored: decode ModRM as a register form */
	t   = x | (0xc000 & (0u - (dz_u32)(sk == DZ__SK_MODRM1)));
	mi  = DZ__T_MRM((a16 << 5) + (((t >> 11) & 0x18) | ((t >> 8) & 7)));
	ml  = ((mi & 15) + ((mi >> 3) & 4 & (0u - (dz_u32)(((x >> 16) & 7) == 5))))
	      & (0u - (la >> 4));
	ic  = la & 15;
	/* size state: AMD << 4 | (mode + W) << 2 | 67 << 1 | 66 (pp = 66 under VEX) */
	t   = smi < 16 ? pfx & 1 : (dz_u32)(((e >> 16) & 3) == 1);
	ks  = ((mode & 3) << 2 | ((e >> 21) & (m64 << 2))) + t + (a67 << 1) + ((mode >> 4) & 16);
	il  = DZ__T_IMMK(ks, ic) & ~(0u - (dz_u32)((ic >= 13) & ((x & 0x3000) != 0)));
	n   = i + 1 + ml + il;
	if (n > DZ_MAX_LEN)
		goto too_long;
	if (n > avail)
		goto trunc;
	st->i = (dz_u8)i;
	st->smi = (dz_u8)smi;
	st->pfx = (dz_u16)pfx;
	st->e = e;
	st->x = x;
	st->la = (dz_u8)la;
	st->mi = (dz_u8)mi;
	st->il = (dz_u8)il;
	st->n = (dz_u8)n;
	st->err = DZ_ERR_NONE;
	return (int)n;
bad:
	if (used > avail)
		goto trunc;
	st->err = (dz_u8)err;
	return DZ_E_INVALID;
too_long:
	if (avail >= DZ_MAX_LEN) {
		st->err = DZ_ERR_LONG;
		return DZ_E_LONG;
	}
trunc:
	st->err = DZ_ERR_TRUNC;
	return DZ_E_TRUNC;
}

/* dz_len for everything its fast path leaves: short buffers and la >= 0x20 */
static DZ__NOINL DZ__FN int dz__len_slow(const dz_u8 *p, dz_usize avail, dz_u32 mode)
{
	DZ__UNINIT dz_u64 win[3];
	DZ__UNINIT struct dz__st st;

	if (avail < DZ__WIN) {
		if (!avail)
			return DZ_E_TRUNC;
		dz__win_fill((dz_u8 *)win, p, avail);
		p = (const dz_u8 *)win;
	}
	return dz__parse(&st, p, avail, mode);
}

DZ_API DZ__FN int dz_len(const void *buf, dz_usize avail, dz_u32 mode)
{
	const dz_u8 *p = (const dz_u8 *)buf;
#ifndef DZ__X32
	dz_u64 w;
#endif
	dz_u32 m64 = (mode >> 1) & 1, a16 = (dz_u32)((mode & 3) == 0) << 5;
	dz_u32 b0, b1, b2, t, pf, r0, r1, f0, f1, rex, esc, sk, rb, la, x;
	dz_u32 ks, mi, ml, ic, il, n;

	/* the fast path reads 8 bytes in place and calls nothing; the parser
	 * gives the same answers and copes with any avail */
	if (dz__unlikely(avail < 8))
		return dz__len_slow(p, avail, mode);
	DZ__HEAD(p);
	if (dz__unlikely(la >= 0x20))           /* prefix, escape, special, no form */
		return dz__len_slow(p, avail, mode);
	/* size state: AMD << 4 | (mode + REX.W) << 2 | 66 */
	ks  = ((mode & 3) << 2 | ((rb >> 1) & 4)) + (dz_u32)(b0 == 0x66) + ((mode >> 4) & 16);
	/* mi bit 5: SIB with mod 0, where base 5 adds a disp32 */
	ml  = ((mi & 15) + ((mi >> 3) & 4 & (0u - (dz_u32)(((x >> 16) & 7) == 5))))
	      & (0u - (la >> 4));
	ic  = la & 15;
	/* classes 13 / 14 (F6 / F7): an immediate only for /0 and /1 */
	il  = DZ__T_IMMK(ks, ic) & ~(0u - (dz_u32)((ic >= 13) & ((x & 0x3000) != 0)));
	n   = sk + 1 + ml + il;
	(void)rex;
	return dz__likely(n <= avail) ? (int)n : DZ_E_TRUNC;
}

#ifndef DZ_LEN_ONLY

/* ------------------------------------------------------------ decode */

#if defined(__GNUC__) || defined(__clang__)
#define DZ__OFF(m) __builtin_offsetof(struct dz_insn, m)
#else
#define DZ__OFF(m) ((dz_usize)&((struct dz_insn *)0)->m)
#endif
/* the byte fields are stored four at a time */
DZ__CHK(o_insn, DZ__OFF(len) == 0 && DZ__OFF(imm_off) == 4 && DZ__OFF(enc) == 7 &&
                DZ__OFF(opcode) == 12 && DZ__OFF(szs) == 15 && DZ__OFF(reg) == 24 &&
                DZ__OFF(scale) == 28 && DZ__OFF(imm_cls) == 31);

/* one selector probe: the recipe squeezes the bits of fw it names into an index */
static DZ__FN dz_u32 dz__probe(dz_u32 shape, dz_u32 fw)
{
	dz_u32 s = DZ__T_SHP(shape);
	dz_u32 r = s & ((1u << DZ__RCP_BITS) - 1);

	return DZ__T_SEL((s >> DZ__RCP_BITS) +
	                 (((fw & DZ__T_RCP_MASK(r)) * DZ__T_RCP_MUL(r)) >> DZ__T_RCP_SH(r)));
}

/* no length: every field zero or "none", err says why */
static DZ__NOINL DZ__FN int dz__fail(struct dz_insn *insn, int ret, dz_u32 err)
{
	dz_u8 *o = (dz_u8 *)insn;
	dz_u32 none = 0xffff0000u;              /* base, index = 0xff */

	/* opaque, so that no compiler folds these stores into a vector constant
	 * of its own (a relocation outside the table) */
	DZ__OPAQUE(none);
	DZ__ST32(o, 0);
	DZ__ST32(o + 4, 0);
	insn->mnem = DZ_MN_INVALID;
	insn->form = 0;
	DZ__ST32(o + 12, 0);
	insn->ext = 0;
	insn->pfx = 0;
	insn->seg = (dz_u8)(none >> 16);
	insn->flags = 0;
	DZ__ST32(o + 24, none);
	DZ__ST32(o + 28, err << 16);
	insn->disp = 0;
	insn->imm = 0;
	return ret;
}

/*
 * PLAN 7.4, identification: root -> shape -> at most two probes -> row ->
 * class and validity record.  Fills st->op, row, w, c and completes st->e.
 */
DZ__STAGE DZ__FN void dz__ident(struct dz__st *st, const dz_u8 *p, dz_u32 mode, dz_u32 leg)
{
	dz_u32 m64 = (mode >> 1) & 1;
	dz_u32 smi = st->smi, pfx = st->pfx, e = st->e, x = st->x;
	dz_u32 op, a67, a16, mod3, lg, fw, fl, fv, nd, row, c, d, t;

	op   = x & 0xff;
	if (!leg && dz__unlikely(smi == 15)) {  /* 3DNow!: the last byte is the opcode */
		op = p[st->n - 1];
		st->il = 0;
		st->la = 0x10;
	}
	a67  = (pfx >> 1) & 1;
	a16  = ((dz_u32)((mode & 3) == 0) ^ a67) & (m64 ^ 1);
	mod3 = (x >> 14) & (x >> 15) & 1;
	lg   = leg ? ~0u : 0u - (dz_u32)(smi < 16);  /* all ones: legacy space */
	/* ext carries the map and the mandatory prefix for legacy opcodes too */
	e   |= ((smi & 7) << 8 | DZ__PP(pfx) << 16) & lg;

	t    = DZ__T_SM_ROOT(smi);
	nd   = DZ__T_ROOT(t, op);
	/* filter word, common part: rm reg mod3 67 mode EA16 EA64 pp W */
	/* rm and reg sit in fw as in ModRM; pp and W at their ext places */
	fw   = ((x >> 8) & 0x3f) | mod3 << DZ__FW_MOD3 | a67 << DZ__FW_A67 |
	       (mode & 3) << DZ__FW_MODE0 | a16 << DZ__FW_EA16 | (m64 & (a67 ^ 1)) << DZ__FW_EA64 |
	       (e & (3u << DZ__FW_PP0 | 1u << DZ__FW_W));
	/* legacy: 66 F2 F3 REX2, B3 (ext bit 13) B4 (ext bit 11) and the
	 * feature flags; NO_HINTS implies NO_CET and cancels MPX */
	t    = (mode | (mode & DZ_F_NO_HINTS) >> 1) & ~((mode & DZ_F_NO_HINTS) >> 3);
	fl   = (pfx & DZ_PFX_66) << DZ__FW_P66 | (dz_u32)((pfx & DZ_PFX_F2) != 0) << DZ__FW_F2 |
	       (dz_u32)((pfx & DZ_PFX_F3) != 0) << DZ__FW_F3 |
	       (dz_u32)((pfx & DZ_PFX_REX2) != 0) << DZ__FW_REX2 |
	       ((e >> 13) & 1) << DZ__FW_B3 | ((e >> 11) & 1) << DZ__FW_B4 |
	       ((t << DZ__FW_FLAG_SHIFT) & DZ__FW_FLAG_MASK);
	/* vector: NO_APX, aaa (ext 26:24) != 0, L'L (ext 30:29) = 3 without
	 * rounding (b, ext 28, on a register form); X4 aaa V4 b L'L z */
	fv   = (dz_u32)((mode & DZ_F_NO_APX) != 0) << DZ__FW_V_NO_APX |
	       (dz_u32)((e & 0x07000000) != 0) << DZ__FW_V_AAANZ |
	       ((dz_u32)((e & 0x60000000) == 0x60000000) & ~((e >> 28) & mod3)) << DZ__FW_V_EVL3 |
	       (e & DZ__FW_EXT_MASK);
	fw  |= fv ^ ((fv ^ fl) & lg);
	t    = dz__probe(nd >> DZ__ROOT_SHAPE, fw);
	if (t & DZ__SEL_LINK)
		t = dz__probe(DZ__NTOP + (t & (DZ__SEL_LINK - 1)), fw);
	row  = t >= DZ__SEL_ERR ? (t & 7) : (nd & DZ__ROOT_FIRST) + t;
	nd   = DZ__T_ROW_MN(row);                   /* 0 for the error rows */
	c    = DZ__T_ROW_CW(row);                   /* 0 for the error rows */
	t    = DZ__T_ROW_REC(row, mod3);
	d    = (fw ^ DZ__T_RV_VAL(t)) & DZ__T_RV_MASK(t);
	if (dz__unlikely(d)) {
		/* only feature bits differ: UD_FEATURE (6); feature and mode bits:
		 * UD_MODE (4); anything else: UD_FILTER (5) */
		t   = (DZ__FW_FEAT_V & ~lg) | (DZ__FW_FEAT_L & lg);
		row = 5 + 2 * (dz_u32)!(d & ~t) - (dz_u32)!(d & ~(t | DZ__FW_MODE));
		nd  = 0;
		c   = 0;
	}
	st->e = e;
	st->op = (dz_u8)op;
	st->row = (dz_u16)row;
	st->w = (dz_u16)nd;
	st->c = c;
}

/* PLAN 7.4, the fields: writes all 48 bytes of *insn */
DZ__STAGE DZ__FN int dz__fill(struct dz_insn *insn, const dz_u8 *p, const struct dz__st *st,
                              dz_u32 mode, dz_u32 leg)
{
	dz_u8 *o = (dz_u8 *)insn;
	dz_u32 m64 = (mode >> 1) & 1;
	dz_u32 smi = st->smi, pfx = st->pfx, e = st->e, x = st->x, mi = st->mi, il = st->il;
	dz_u32 c = st->c, row = st->row, n = st->n;
	dz_u32 hm = st->la >> 4, ic = st->la & 15;      /* has ModRM, immediate class */
	dz_u32 a67, a16, mod3, lg, ok, kind, ll, sib, s5, dsz, offs, mem, nb, rip, base, idx;
	dz_u32 vs, t, m, lo, hi, sx;
#ifndef DZ__X32
	dz_u64 v, sb;
#endif

	a67  = (pfx >> 1) & 1;
	a16  = ((dz_u32)((mode & 3) == 0) ^ a67) & (m64 ^ 1);
	mod3 = (x >> 14) & (x >> 15) & 1;
	lg   = leg ? ~0u : 0u - (dz_u32)(smi < 16);
	ok   = (dz_u32)(row >= DZ__ROW_BIAS);
	kind = leg ? 0 : (c >> DZ__CL_EVEX) & 7;
	/* condition code: opcode low nibble, or SCC with bit 3 un-inverted (kind 4) */
	t    = kind == 4 ? ((e >> 24) & 15) ^ 8 : st->op & 15;
	insn->mnem = (dz_u16)(st->w + (t & (0u - ((c >> DZ__CL_CC) & 1))));
	insn->form = (dz_u16)(row & (0u - ok));

	/* field lengths -> offsets: one multiply makes the running sums */
	sib  = (mi >> 4) & hm;
	s5   = (mi >> 5) & (dz_u32)(((x >> 16) & 7) == 5);
	dsz  = ((mi & 15) - 1 - sib + (s5 << 2)) & (0u - hm);
	offs = (st->i | 1u << 8 | (hm + sib) << 16 | dsz << 24) * 0x01010101u;
	/* len, opc_off, modrm_off, disp_off */
	DZ__ST32(o, n | offs << 8);
	/* imm_off, disp_sz, imm_sz, enc */
	DZ__ST32(o + 4, offs >> 24 | dsz << 8 | il << 16 | smi << 24);

	/* sizes: operand size from the row's policy; 66 counts for legacy
	 * opcodes and, as pp, for APX map 4 (kinds 3..5) */
	t    = (pfx & lg & 1) | ((dz_u32)(kind >= 3) & (dz_u32)(((e >> 16) & 3) == 1));
	t   += (mode & 3) << 1 | ((e >> 22) & (m64 << 1));
	t    = DZ__T_OSZ((c >> DZ__CL_OSZ) & 15, t);
	t   |= (2 - a16 + (m64 & (a67 ^ 1))) << 2;
	ll   = (e >> 29) & 3;
	ll  -= ll >> 1 & ll;                    /* L'L = 3 counts as 512 */
	/* EVEX.b on a register form: L'L is the rounding mode, the length 512 */
	m    = (dz_u32)(kind == 1) & (e >> 28) & mod3;
	t   |= ((ll & (0u - (m ^ 1))) | m << 1) << 4 | (mode & 3) << 6;
	/* opcode, modrm, sib, szs */
	DZ__ST32(o + 12, st->op | (x & (0xff00 & (0u - hm))) | (x & (0xff0000 & (0u - sib))) |
	                 t << 24);
	insn->ext = e;
	insn->pfx = (dz_u16)pfx;

	/* memory operand */
	mem  = hm & ~(mi >> 7);
	nb   = (mi >> 6) | s5;                  /* no base register */
	vs   = (c >> DZ__CL_VSIB) & 1;
	t    = ((e >> 10) & 8) | ((e >> 7) & 16);       /* B3, B4 */
	base = ((x >> (8 + (sib << 3))) & 7) | t;
	/* index: X3, then X4, or V4 for a vector index; 4 without them is none */
	idx  = ((x >> 19) & 7) | ((e >> 11) & 8) | ((e >> (vs ? 23 : 14)) & 16);
	idx |= 0xff & (0u - ((sib ^ 1) | ((vs ^ 1) & (dz_u32)(idx == 4))));
	if (dz__unlikely(a16)) {
		/* rm -> base BX BX BP BP SI DI BP BX, index SI DI SI DI - - - - */
		base = (0x35765533u >> ((x >> 6) & 0x1c)) & 15;
		idx  = (6 | ((x >> 8) & 1)) | (0xff & (0u - ((x >> 10) & 1)));
	}
	rip  = (mi >> 6) & (sib ^ 1) & m64 & mem;
	base = (base | (0xff & (0u - ((nb | (mem ^ 1)) & 1)))) - rip;       /* 0xfe: rip */
	idx |= 0xff & (0u - (mem ^ 1));
	/* reg, rm, base, index */
	DZ__ST32(o + 24, ((((x >> 11) & 7) | ((e >> 12) & 8) | ((e >> 8) & 16)) & (0u - hm)) |
	                 ((((x >> 8) & 7) | t) & (0u - hm)) << 8 | base << 16 | idx << 24);
	/* segment: the prefix, else SS for a base of SP / BP, else DS; moffs too */
	t    = (pfx >> 5) & 7;
	m    = (0x30u >> (base & 31)) & (dz_u32)(base < 32) & 1;
	t    = t ? t - 1 : 3 - m;
	m    = mem | (dz_u32)(ic == DZ_IC_MOFFS);
	insn->seg = (dz_u8)(t | (0xff & (0u - (m ^ 1))));
	insn->flags = (dz_u8)(hm | sib << 1 | m << 2 | rip << 3 | ((c >> DZ__CL_REL) & 1) << 4 |
	                      (vs & sib) << 5 | ((dz_u32)(kind == 1) & (e >> 28) & mem) << 6);
	/* classes 13 / 14 are ib / iz when the form has the immediate */
	t    = ic >= 13 ? (2 * (ic - 13) + 1) & (0u - (dz_u32)(il != 0)) : ic;
	/* scale, vvvv (not for SCC + DFV rows), err, imm_cls */
	DZ__ST32(o + 28, ((x >> 22) & 3 & (0u - sib)) |
	                 ((((e >> 19) & 15) | ((e >> 23) & 16)) & (0u - (dz_u32)(kind != 4))) << 8 |
	                 (row & (0u - (ok ^ 1))) << 16 | t << 24);

	/* displacement: sign-extend dsz bytes, then disp8 * N */
	t    = ((dsz << 3) - 1) & 31;
	m    = 1u << t;
	lo   = DZ__LD32(p + ((offs >> 16) & 0xff)) & ((m << 1) - 1);
	lo   = ((lo ^ m) - m) & (0u - (dz_u32)(dsz != 0));
	t    = (c >> DZ__CL_D8) & 63;
	m    = ll | (3 & (0u - ((e >> 28) & DZ__T_D8_BCST(t))));
	m    = DZ__T_D8(t, m) + (DZ__T_D8_W(t) & (e >> 23) & m64);
	lo <<= m & (0u - (dz_u32)(dsz == 1));
	insn->disp = (dz_i64)(dz_i32)lo;

	/* immediate: il bytes; classes ib iw iz iv rel8 relz id (and 13, 14) are
	 * sign-extended, the rest raw; a 16:16 far pointer is split */
#ifndef DZ__X32
	/* one 8-byte load cut to il bytes by a shift: the sign bit of il bytes
	 * is bit 63 >> k, and (v ^ s) - s extends from it */
	t    = (64 - (il << 3)) & 63;
	v    = DZ__LD64(p + (offs >> 24)) << t >> t;
	sb   = ((dz_u64)1 << 63 >> t) & (0 - (dz_u64)((0x731eu >> ic) & 1));
	v    = ((v ^ sb) - sb) & (0 - (dz_u64)(il != 0));
	/* 16:16: the selector moves from bit 16 to bit 32 */
	sb   = 0 - (dz_u64)((dz_u32)(ic == DZ_IC_FAR) & (dz_u32)(il == 4));
	v   ^= (v ^ ((v & 0xffff) | (v & 0xffff0000u) << 16)) & sb;
	insn->imm = (dz_i64)v;
#else
	lo   = DZ__LD32(p + (offs >> 24));
	hi   = DZ__LD32(p + (offs >> 24) + 4);
	t    = ((il << 3) - 1) & 31;
	m    = 1u << t;
	lo  &= (((m << 1) - 1) | (0u - (dz_u32)(il > 3))) & (0u - (dz_u32)(il != 0));
	hi  &= (0u - (il >> 3)) | (0xffff & (0u - (dz_u32)(il == 6)));
	sx   = 0u - ((0x731eu >> ic) & (il >> 3 ^ 1) & 1);
	lo   = (lo ^ (m & sx)) - (m & sx);
	hi  |= (0u - (lo >> 31)) & sx;
	sx   = 0u - ((dz_u32)(ic == DZ_IC_FAR) & (dz_u32)(il == 4));
	hi  |= (lo >> 16) & sx;
	lo  &= ~(0xffff0000u & sx);
	insn->imm = (dz_i64)((dz_u64)hi << 32 | lo);
#endif

	/* a branch, not a select: the length must not wait for the row */
	if (dz__unlikely(!(ok | (mode & DZ_F_LAX))))
		return DZ_E_INVALID;
	return (int)n;
}

static DZ__NOINL DZ__FN void dz__ident_any(struct dz__st *st, const dz_u8 *p, dz_u32 mode)
{
	dz__ident(st, p, mode, 0);
}

static DZ__NOINL DZ__FN int dz__fill_any(struct dz_insn *insn, const dz_u8 *p,
                                         const struct dz__st *st, dz_u32 mode)
{
	return dz__fill(insn, p, st, mode, 0);
}

/* dz_decode for everything its fast path leaves, through the parser */
static DZ__NOINL DZ__FN int dz__decode_slow(struct dz_insn *insn, const dz_u8 *p, dz_usize avail,
                                            dz_u32 mode)
{
	DZ__UNINIT dz_u64 win[3];
	DZ__UNINIT struct dz__st st;
	int n;

	if (avail < DZ__WIN) {
		if (!avail)
			return dz__fail(insn, DZ_E_TRUNC, DZ_ERR_TRUNC);
		dz__win_fill((dz_u8 *)win, p, avail);
		p = (const dz_u8 *)win;
	}
	n = dz__parse(&st, p, avail, mode);
	if (n < 0)
		return dz__fail(insn, n, st.err);
	dz__ident_any(&st, p, mode);
	return dz__fill_any(insn, p, &st, mode);
}

DZ_API DZ__FN int dz_decode(struct dz_insn *insn, const void *buf, dz_usize avail, dz_u32 mode)
{
	const dz_u8 *p = (const dz_u8 *)buf;
	DZ__UNINIT struct dz__st st;
#ifndef DZ__X32
	dz_u64 w;
#endif
	dz_u32 m64 = (mode >> 1) & 1, a16 = (dz_u32)((mode & 3) == 0) << 5;
	dz_u32 b0, b1, b2, t, pf, r0, r1, f0, f1, rex, esc, sk, rb, la, x;
	dz_u32 mi, il, n;

	/* in place with DZ__WIN readable bytes: the stages load up to 8 bytes
	 * at the displacement and at the immediate */
	if (dz__unlikely(avail < DZ__WIN))
		return dz__decode_slow(insn, p, avail, mode);
	DZ__HEAD(p);
	if (dz__unlikely(la >= 0x20))           /* prefix, escape, special, no form */
		return dz__decode_slow(insn, p, avail, mode);
	/* PLAN 7.2, keeping what dz_len drops; n <= 15 < avail */
	t   = ((mode & 3) << 2 | ((rb >> 1) & 4)) + (dz_u32)(b0 == 0x66) + ((mode >> 4) & 16);
	il  = DZ__T_IMMK(t, la & 15)
	      & ~(0u - (dz_u32)(((la & 15) >= 13) & ((x & 0x3000) != 0)));
	n   = sk + 1 + il
	      + (((mi & 15) + ((mi >> 3) & 4 & (0u - (dz_u32)(((x >> 16) & 7) == 5))))
	         & (0u - (la >> 4)));
	st.i   = (dz_u8)sk;
	st.smi = (dz_u8)esc;                    /* legacy map 0 or 1 */
	/* the one prefix, by its lt code; REX */
	t      = ((DZ__T_LT(m64, b0) & 31) + 11 * m64) & (0u - pf);
	st.pfx = (dz_u16)((DZ__T_PFX_SET(t) & (0u - pf)) | rex << 8);
	st.e   = (rb & 7) << 13 | (rb & 8) << 20;
	st.x   = x;
	st.la  = (dz_u8)la;
	st.mi  = (dz_u8)mi;
	st.il  = (dz_u8)il;
	st.n   = (dz_u8)n;
	dz__ident(&st, p, mode, 1);
	return dz__fill(insn, p, &st, mode, 1);
}

#endif /* DZ_LEN_ONLY */
#endif /* DZ_NO_DECODER */

#ifdef __cplusplus
}
#endif

#endif /* DIZAM_IMPL_ONCE */
#endif /* DZ_IMPLEMENTATION */
