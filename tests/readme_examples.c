/*
 * Every code example in README.md, compiled against the declarations.
 * Compile-only: the library functions are not implemented yet.
 */
#define DZ_CFG_NAME_LOOKUP
#include "../dizam.h"

static int writes_memory, changes_rsp;
static dz_u64 branch_to, data_at;

int ex_len(const void *ptr, dz_usize avail)
{
	int n = dz_len(ptr, avail, DZ_64);

	if (n < 0)
		return n;
	return n;
}

void ex_id(const void *ptr, dz_usize avail, dz_u64 addr)
{
	struct dz_insn insn;
	int n;

	n = dz_id(&insn, ptr, avail, DZ_64);
	if (n > 0 && insn.mnem == DZ_MN_CALL) {
		dz_fill(&insn);
		branch_to = dz_target(&insn, addr);
	}
}

void ex_print(const void *ptr, dz_usize avail, dz_u64 addr)
{
	struct dz_insn insn;
	char txt[DZ_FMT_MAX];

	if (dz_decode(&insn, ptr, avail, DZ_64) > 0)
		dz_format(txt, sizeof(txt), &insn, addr, DZ_FMT_INTEL);
}

int ex_quick_emit(void)
{
	struct dz_asm a;
	struct dz_label lbl[4];
	struct dz_fixup fix[4];
	dz_u8 code[64];
	int done, size;

	dz_asm_init(&a, DZ_64, code, sizeof(code));
	dz_asm_labels(&a, lbl, 4, fix, 4);
	done = dz_new_label(&a);
	dz_emit(&a, DZ_MN_TEST, DZ_EAX, DZ_EAX);
	dz_emit(&a, DZ_MN_JZ, dz_lbl(done));
	dz_emit(&a, DZ_MN_INC, DZ_EAX);
	dz_bind(&a, done);
	dz_emit(&a, DZ_MN_RET);
	size = dz_asm_end(&a);
	return size;
}

void dump(const dz_u8 *code, dz_usize size, dz_u64 addr, void (*out)(const char *))
{
	struct dz_insn insn;
	char txt[DZ_FMT_MAX];
	dz_usize off = 0;

	while (off < size) {
		int n = dz_decode(&insn, code + off, size - off, DZ_64);

		if (n == DZ_E_TRUNC || n == DZ_E_LONG)
			break;
		if (n < 0) {
			out("(bad)");
			n = insn.len ? insn.len : 1;
		} else {
			dz_format(txt, sizeof(txt), &insn, addr + off, DZ_FMT_INTEL);
			out(txt);
		}
		off += (dz_usize)n;
	}
}

void ex_detail(const void *ptr, dz_usize avail, dz_u64 addr)
{
	struct dz_insn insn;
	struct dz_op op[DZ_MAX_OPS];
	struct dz_info info;
	int i, nops;

	if (dz_decode(&insn, ptr, avail, DZ_64) > 0) {
		if (insn.flags & DZ_IF_REL)
			branch_to = dz_target(&insn, addr);
		if (insn.flags & DZ_IF_RIPREL)
			data_at = dz_target(&insn, addr);
		if (insn.imm_cls == DZ_IC_MOFFS || insn.imm_cls == DZ_IC_ABS64)
			data_at = dz_target(&insn, addr);
		nops = dz_ops(&insn, op, DZ_MAX_OPS);
		for (i = 0; i < nops; i++)
			if (op[i].kind == DZ_OP_MEM && (op[i].acc & DZ_ACC_W))
				writes_memory = 1;
		dz_detail(&insn, &info);
		if (info.gpr_wr & (1u << 4))
			changes_rsp = 1;
	}
}

int ex_enc(const void *src, dz_usize avail)
{
	dz_u8 b[DZ_MAX_LEN];
	struct dz_insn insn;
	struct dz_op op[DZ_MAX_OPS];
	dz_u8 out[DZ_MAX_LEN];
	int nops, n;

	n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD, DZ_RAX, DZ_RCX);
	n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD, DZ_RAX, dz_imm(1));
	n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_MOV, DZ_RAX, dz_ptr(8, DZ_RSP, 8));
	n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_XADD | DZ_LOCK, dz_ptr(8, DZ_RDI, 0), DZ_RCX);
	n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_RET);
	n = dz_enc_at(b, sizeof(b), DZ_64, 0x1000, DZ_MN_JMP, dz_to(0x1000));
	n = dz_enc_at(b, sizeof(b), DZ_64, 0x1000, DZ_MN_JMP | DZ_LONG, dz_to(0x1000));
	n = dz_enc_at(b, sizeof(b), DZ_64, 0x1000, DZ_MN_MOV, DZ_RAX, dz_mem_rip(8, 0x1017));
	n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_MOV, DZ_RAX,
		   dz_seg(dz_mem(8, DZ_RBX, DZ_RCX, 4, 16), DZ_GS));
	n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_MOV, DZ_RAX, dz_ptr(8, dz_reg(DZ_R_RSP), 0));
	n = dz_enc(b, sizeof(b), DZ_64, DZ_MN_MOV, DZ_RAX, dz_mem(8, DZ_NONE, DZ_RCX, 8, 0));
	n = dz_mnem_find("mov", 3);

	dz_decode(&insn, src, avail, DZ_64);
	nops = dz_ops(&insn, op, DZ_MAX_OPS);
	n = dz_enc_form(out, sizeof(out), DZ_64, 0, insn.form, dz_mods(&insn), op, (dz_u32)nops);
	n = dz_find_form(DZ_64, DZ_MN_ADD, op, (dz_u32)nops);
	n = dz_nop(out, 3, DZ_64);
	return n;
}

int ex_asm(const void *data, dz_u32 data_sz)
{
	struct dz_asm a;
	struct dz_label lbl[4];
	struct dz_fixup fix[8];
	dz_u8 code[128];
	int top, tbl, n;

	dz_asm_init(&a, DZ_64 | DZ_F_TRACK, code, sizeof(code));
	dz_asm_labels(&a, lbl, 4, fix, 8);
	dz_asm_org(&a, 0x1000);
	top = dz_new_label(&a);
	tbl = dz_new_label(&a);
	dz_bind(&a, top);
	dz_emit(&a, DZ_MN_DEC, DZ_ECX);
	dz_emit(&a, DZ_MN_JNZ, dz_lbl(top));
	dz_emit(&a, DZ_MN_JZ | DZ_SHORT, dz_lbl(tbl));
	dz_emit(&a, DZ_MN_LEA, DZ_RAX, dz_mem_lbl(0, tbl));
	dz_emit(&a, DZ_MN_RET);
	dz_align(&a, 8);
	dz_bind(&a, tbl);
	dz_db(&a, data, data_sz);
	(void)dz_asm_pos(&a);
	(void)dz_label_off(&a, tbl);
	dz_asm_relax(&a);
	n = dz_asm_end(&a);
	if (n < 0)
		return (int)a.err_pos;
	return n;
}

int make_tramp(dz_u8 *fn, dz_usize fn_avail, dz_u8 *tramp, dz_usize tramp_cap, dz_u64 hook_addr)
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
		return k;
	dz_nop(fn + k, used - k, DZ_64);
	return n + m;
}

void ex_avx(const struct dz_insn *pi)
{
	dz_u8 b[DZ_MAX_LEN];
	struct dz_insn insn = *pi;
	dz_u32 mask, zeroing, bits;

	dz_enc(b, sizeof(b), DZ_64, DZ_MN_VADDPS, DZ_ZMM0, DZ_ZMM0, DZ_ZMM1);
	dz_enc(b, sizeof(b), DZ_64, DZ_MN_VADDPS | DZ_MASK(1) | DZ_ZERO, DZ_ZMM0, DZ_ZMM0, DZ_ZMM1);
	dz_enc(b, sizeof(b), DZ_64, DZ_MN_VADDPS, DZ_ZMM0, DZ_ZMM1, dz_bcst(dz_ptr(4, DZ_RAX, 0)));
	dz_enc(b, sizeof(b), DZ_64, DZ_MN_VADDPD | DZ_ER_RN, DZ_ZMM1, DZ_ZMM2, DZ_ZMM3);
	dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD, DZ_R16, DZ_RCX);
	dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD, DZ_RAX, DZ_RBX, DZ_RCX);
	dz_enc(b, sizeof(b), DZ_64, DZ_MN_ADD | DZ_NF, DZ_RAX, DZ_RBX, DZ_RCX);
	dz_enc(b, sizeof(b), DZ_64, DZ_MN_CCMPB | DZ_DFV(8), DZ_RAX, DZ_RBX);
	if ((insn.enc >> 4) == DZ_ENC_EVEX) {
		mask = DZ_X_MASK(&insn);
		zeroing = DZ_X_Z(&insn);
		bits = DZ_VL(&insn);
		(void)mask;
		(void)zeroing;
		(void)bits;
	}
	(void)dz_version();
}
