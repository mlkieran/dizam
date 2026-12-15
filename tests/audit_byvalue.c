/*
 * By-value translation unit for tools/dz_audit.py (PLAN.md section 9,
 * condition 6).  Includes the declarations only and drives the by-value
 * operand constructors and the dz_enc / dz_enc_at / dz_emit wrappers with 0,
 * 1, 2, 3 and 5 operands.  One call per function, so the -O0 frame of each
 * stays what a single user call costs.  Nothing here is run; the object is
 * inspected for runtime calls, indirect jumps and frame size.
 */
#include "../dizam.h"

/* ---------------------------------------------------------------- dz_enc */

int bv_enc0(void *dst, dz_usize cap)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_RET);
}

int bv_enc1_reg(void *dst, dz_usize cap, dz_u32 r)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_PUSH, dz_reg(r));
}

int bv_enc1_imm(void *dst, dz_usize cap, dz_i64 v)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_PUSH, dz_imm(v));
}

int bv_enc1_to(void *dst, dz_usize cap, dz_u64 target)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_JMP, dz_to(target));
}

int bv_enc1_far(void *dst, dz_usize cap, dz_u32 sel, dz_u32 off)
{
	return dz_enc(dst, cap, DZ_32, DZ_MN_JMP, dz_far(sel, off));
}

int bv_enc2_ptr(void *dst, dz_usize cap, dz_i32 disp)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_MOV, DZ_RAX, dz_ptr(8, DZ_RSP, disp));
}

int bv_enc2_mem_seg(void *dst, dz_usize cap, dz_u32 scale, dz_i32 disp)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_MOV, DZ_RAX,
	              dz_seg(dz_mem(8, DZ_RBX, DZ_RCX, scale, disp), DZ_GS));
}

int bv_enc2_none(void *dst, dz_usize cap)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_LEA, DZ_RAX, dz_mem(0, DZ_NONE, DZ_RCX, 8, 0));
}

int bv_enc2_a32(void *dst, dz_usize cap)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_LEA, DZ_RAX, dz_a32(dz_ptr(0, DZ_RDI, 4)));
}

int bv_enc3_bcst(void *dst, dz_usize cap)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_VADDPS | DZ_MASK(1), DZ_ZMM0, DZ_ZMM1,
	              dz_bcst(dz_ptr(4, DZ_RAX, 0)));
}

int bv_enc5(void *dst, dz_usize cap)
{
	return dz_enc(dst, cap, DZ_64, DZ_MN_VPERMIL2PS, DZ_XMM0, DZ_XMM1, DZ_XMM2,
	              DZ_XMM3, dz_imm(2));
}

/* ------------------------------------------------------------- dz_enc_at */

int bv_enc_at0(void *dst, dz_usize cap, dz_u64 addr)
{
	return dz_enc_at(dst, cap, DZ_64, addr, DZ_MN_NOP);
}

int bv_enc_at1(void *dst, dz_usize cap, dz_u64 addr, dz_u64 target)
{
	return dz_enc_at(dst, cap, DZ_64, addr, DZ_MN_JMP | DZ_LONG, dz_to(target));
}

int bv_enc_at2(void *dst, dz_usize cap, dz_u64 addr, dz_u64 data)
{
	return dz_enc_at(dst, cap, DZ_64, addr, DZ_MN_MOV, DZ_RAX, dz_mem_rip(8, data));
}

int bv_enc_at3(void *dst, dz_usize cap, dz_u64 addr, dz_i64 v)
{
	return dz_enc_at(dst, cap, DZ_64, addr, DZ_MN_IMUL, DZ_RAX, DZ_RCX, dz_imm(v));
}

int bv_enc_at5(void *dst, dz_usize cap, dz_u64 addr)
{
	return dz_enc_at(dst, cap, DZ_64, addr, DZ_MN_VPERMIL2PS, DZ_XMM0, DZ_XMM1,
	                 dz_ptr(16, DZ_RSP, 32), DZ_XMM3, dz_imm(1));
}

/* --------------------------------------------------------------- dz_emit */

int bv_emit0(struct dz_asm *as)
{
	return dz_emit(as, DZ_MN_RET);
}

int bv_emit1_lbl(struct dz_asm *as, int label)
{
	return dz_emit(as, DZ_MN_JZ, dz_lbl(label));
}

int bv_emit2_mem_lbl(struct dz_asm *as, int label)
{
	return dz_emit(as, DZ_MN_LEA, DZ_RAX, dz_mem_lbl(0, label));
}

int bv_emit2_seg(struct dz_asm *as)
{
	return dz_emit(as, DZ_MN_MOV, DZ_RAX, dz_seg(dz_ptr(8, DZ_NONE, 0x28), DZ_FS));
}

int bv_emit3(struct dz_asm *as, dz_i64 v)
{
	return dz_emit(as, DZ_MN_IMUL, DZ_ECX, DZ_ECX, dz_imm(v));
}

int bv_emit5(struct dz_asm *as)
{
	return dz_emit(as, DZ_MN_VPERMIL2PS, DZ_XMM0, DZ_XMM1, DZ_XMM2,
	               dz_bcst(dz_ptr(16, DZ_RAX, 0)), dz_imm(3));
}
