// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This file is a downstream extension and NOT affiliated, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

// selinux_hide's list, hand-rolled hazard pointers via C11 atomics

#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE

void ksu_selinux_hide_init();
void ksu_selinux_hide_exit();

static int sepol_expected_argc(u32 cmd);

// flex array
struct ksu_hide_buf {
	size_t len;
	char data[];
} __attribute__((aligned(sizeof(size_t))));

// types
// :type1:\0:type2:\0:type3:\0
static struct ksu_hide_buf *ksu_hide_type_list __read_mostly = nullptr;

// rules
// :src1:\0:tgt1:\0:src2:\0:tgt2:\0:src3:\0:tgt3:\0
static struct ksu_hide_buf *ksu_hide_rule_list __read_mostly = nullptr;

static DEFINE_MUTEX(selinux_hide_list_mutex);

static struct ksu_hide_buf *__percpu *ksu_selinux_hide_hazptr_slot __read_mostly = nullptr;

static inline void ksu_selinux_hide_alloc_hazptr_slot(void)
{
	ksu_selinux_hide_hazptr_slot = alloc_percpu(struct ksu_hide_buf *);

	// asshole assert nofail.
	if (!ksu_selinux_hide_hazptr_slot) {
		__builtin_trap();
		__builtin_unreachable();
	}

	unsigned int cpu;
	for_each_possible_cpu(cpu) {
		struct ksu_hide_buf **slot = per_cpu_ptr(ksu_selinux_hide_hazptr_slot, cpu);
		pr_info("selinux_hide: hazptr_slot: 0x%lx cpu: %u \n", (uintptr_t)slot, cpu );
	}
}

// NOTE: can ret null on uninitialized state
static inline struct ksu_hide_buf *ksu_selinux_hide_get_buf(struct ksu_hide_buf **g_buf)
{
	// reader has to pin its own slot
	preempt_disable();
	struct ksu_hide_buf **slot = this_cpu_ptr(ksu_selinux_hide_hazptr_slot);
	struct ksu_hide_buf *buf;

check_buf:
	buf = __atomic_load_n(g_buf, __ATOMIC_ACQUIRE);
	__atomic_store_n(slot, buf, __ATOMIC_RELEASE);

	if (buf != __atomic_load_n(g_buf, __ATOMIC_ACQUIRE))
		goto check_buf;

	return buf;
}

static inline void ksu_selinux_hide_put_buf(struct ksu_hide_buf **unused)
{
	struct ksu_hide_buf **slot = this_cpu_ptr(ksu_selinux_hide_hazptr_slot);
	__atomic_store_n(slot, NULL, __ATOMIC_RELEASE);
	
	preempt_enable();
}

static inline void ksu_selinux_hide_hazptr_free(struct ksu_hide_buf *old_ptr)
{
	if (!old_ptr)
		return;

	// acquire it on ALL cpus!
	// only free it once ALL slots say that their slot no longer contains old ptr
	unsigned int cpu;
	for_each_possible_cpu(cpu) {
		struct ksu_hide_buf **slot = per_cpu_ptr(ksu_selinux_hide_hazptr_slot, cpu);
		while (__atomic_load_n(slot, __ATOMIC_ACQUIRE) == old_ptr)
			cpu_relax();
	}

	kfree(old_ptr);
}

static noinline void ksu_add_shit_to_list(u32 cmd, const char *args[])
{
	if (!args || !args[0])
		return;

	guarded_mutex_lock(&selinux_hide_list_mutex);

	int argc = sepol_expected_argc(cmd);

	if (cmd == KSU_SEPOLICY_CMD_TYPE || cmd == KSU_SEPOLICY_CMD_TYPE_ATTR || cmd == KSU_SEPOLICY_CMD_TYPE_STATE || cmd == KSU_SEPOLICY_CMD_ATTR) {
		
		const char *name = args[0];
		size_t needed_len = strlen(name) + 3; // :type:\0

		if (!ksu_hide_type_list)
			goto skip_type_dup_check;

		// anti duplicate
		size_t offset = 0;
		while (ksu_hide_type_list->len > offset) {
			const char *current_type = ksu_hide_type_list->data + offset;

			char tmp_buf[64];
			snprintf(tmp_buf, sizeof(tmp_buf), ":%s:", name);

			if (!strcmp(current_type, tmp_buf))
				return;

			offset = offset + strlen(current_type) + 1;
		}

	skip_type_dup_check:;
		size_t old_len = (ksu_hide_type_list) ? ksu_hide_type_list->len : 0;
		size_t new_total_len = old_len + needed_len;

		struct ksu_hide_buf *new_ptr = kmalloc(sizeof(*new_ptr) + new_total_len, GFP_KERNEL | __GFP_NOFAIL);
		new_ptr->len = new_total_len;

		if (ksu_hide_type_list && old_len > 0)
			memcpy(new_ptr->data, ksu_hide_type_list->data, old_len);

		char *w_ptr = new_ptr->data + old_len;
		sprintf(w_ptr, ":%s:", name);

		struct ksu_hide_buf *old_ptr = __atomic_exchange_n(&ksu_hide_type_list, new_ptr, __ATOMIC_ACQ_REL);
		ksu_selinux_hide_hazptr_free(old_ptr);

		pr_info("selinux_hide: tracking type: %s\n", w_ptr);


	} else if (argc >= 2) {

		if (!args[1])
			return;

		const char *src = args[0];
		const char *tgt = args[1];

		size_t src_needed = strlen(src) + 3; // :src:\0
		size_t tgt_needed = strlen(tgt) + 3; // :tgt:\0
		size_t needed_len = src_needed + tgt_needed;

		if (!ksu_hide_rule_list)
			goto skip_rule_dup_check;

		// anti duplicate
		size_t offset = 0;
		while (ksu_hide_rule_list->len > offset) {
			const char *src_chk = ksu_hide_rule_list->data + offset;
			size_t src_sz = strlen(src_chk) + 1; // for \0

			const char *tgt_chk = src_chk + src_sz;
			size_t tgt_sz = strlen(tgt_chk) + 1; // for \0

			char src_buf[64], tgt_buf[64];
			snprintf(src_buf, sizeof(src_buf), ":%s:", src);
			snprintf(tgt_buf, sizeof(tgt_buf), ":%s:", tgt);

			if (!strcmp(src_chk, src_buf) && !strcmp(tgt_chk, tgt_buf))
				return;

			offset = offset + src_sz + tgt_sz;
		}

	skip_rule_dup_check:;
		size_t old_len = (ksu_hide_rule_list) ? ksu_hide_rule_list->len : 0;
		size_t new_total_len = old_len + needed_len;

		struct ksu_hide_buf *new_ptr = kmalloc(sizeof(*new_ptr) + new_total_len, GFP_KERNEL | __GFP_NOFAIL);
		new_ptr->len = new_total_len;

		if (ksu_hide_rule_list && old_len > 0)
			memcpy(new_ptr->data, ksu_hide_rule_list->data, old_len);

		char *w_ptr_src = new_ptr->data + old_len;
		sprintf(w_ptr_src, ":%s:", src);

		char *w_ptr_tgt = w_ptr_src + strlen(w_ptr_src) + 1;
		sprintf(w_ptr_tgt, ":%s:", tgt);

		struct ksu_hide_buf *old_ptr = __atomic_exchange_n(&ksu_hide_rule_list, new_ptr, __ATOMIC_ACQ_REL);
		ksu_selinux_hide_hazptr_free(old_ptr);

		pr_info("selinux_hide: tracking rule: %s %s\n", w_ptr_src, w_ptr_tgt);

	}

	return;
}

struct ksu_ctx_type {
	char *ptr;
	size_t len;
};

static __always_inline struct ksu_ctx_type ksu_extract_ctx_type(char *str, size_t bound)
{
	struct ksu_ctx_type res = { nullptr, 0 };
	if (!str || !bound)
		return res;

	char *first = __builtin_memchr(str, ':', bound);
	if (!first)
		return res;

	size_t rem1 = bound - (size_t)(first - str) - 1;
	if (!rem1)
		return res;

	char *second = __builtin_memchr(first + 1, ':', rem1);
	if (!second)
		return res;

	char *tstart = second + 1;
	size_t rem2 = bound - (size_t)(tstart - str);
	if (!rem2)
		return res;

	size_t tlen = 0;
	while (tlen < rem2) {
		char ch = tstart[tlen];
		if (ch == ':' || ch == '\0' || ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t')
			break;
		tlen++;
	}

	if (!tlen)
		return res;

	res.ptr = tstart;
	res.len = tlen;
	return res;
}

static __always_inline bool ksu_type_in_list(const struct ksu_ctx_type t, const struct ksu_hide_buf *type_buf)
{
	if (unlikely(!type_buf || !t.ptr || !t.len))
		return false;

	bool matched = false;
	size_t offset = 0;

	// Scan the full list without early exit so matched and unmatched types take the same path.
	while (offset < type_buf->len) {
		const char *entry = type_buf->data + offset;
		size_t entry_len = strlen(entry);

		if (likely(entry_len > 2)) {
			const char *name = entry + 1;
			size_t name_len = entry_len - 2;
			if (t.len == name_len) {
				unsigned char diff = 0;
				for (size_t i = 0; i < name_len; i++)
					diff |= (unsigned char)(t.ptr[i] ^ name[i]);
				matched |= (diff == 0);
			}
		}

		offset += entry_len + 1;
	}

	return matched;
}

static __always_inline bool ksu_rule_in_list(const struct ksu_ctx_type src, const struct ksu_ctx_type tgt,
					     const struct ksu_hide_buf *rule_buf)
{
	if (unlikely(!rule_buf || !src.ptr || !src.len || !tgt.ptr || !tgt.len))
		return false;

	bool matched = false;
	size_t offset = 0;

	while (offset < rule_buf->len) {
		const char *src_entry = rule_buf->data + offset;
		size_t src_entry_len = strlen(src_entry);
		const char *tgt_entry = src_entry + src_entry_len + 1;
		size_t tgt_entry_len = strlen(tgt_entry);

		if (likely(src_entry_len > 2 && tgt_entry_len > 2)) {
			size_t s_len = src_entry_len - 2;
			size_t t_len = tgt_entry_len - 2;
			if (src.len == s_len && tgt.len == t_len) {
				unsigned char diff = 0;
				for (size_t i = 0; i < s_len; i++)
					diff |= (unsigned char)(src.ptr[i] ^ src_entry[1 + i]);
				for (size_t i = 0; i < t_len; i++)
					diff |= (unsigned char)(tgt.ptr[i] ^ tgt_entry[1 + i]);
				matched |= (diff == 0);
			}
		}

		offset += src_entry_len + 1 + tgt_entry_len + 1;
	}

	return matched;
}

static __always_inline void ksu_invalidate_type_cond(struct ksu_ctx_type t, bool invalidate)
{
	if (unlikely(!t.ptr || !t.len))
		return;

	// Mutate the 2nd char when len >= 2 (preserving the 1st char for symtab bucket ordering),
	// or 1st char when len == 1. '?' is not a valid SELinux type identifier character.
	size_t idx = (t.len >= 2) ? 1 : 0;
	unsigned char mask = (unsigned char)-(int)invalidate;
	unsigned char orig = (unsigned char)t.ptr[idx];
	unsigned char mutated = (orig != '?') ? (unsigned char)'?' : (unsigned char)'!';
	*(volatile char *)&t.ptr[idx] = (char)((orig & ~mask) | (mutated & mask));
}

static __always_inline bool ksu_sanitize_context_buf(char *str, size_t limit_in, const bool types_only)
{
	if (unlikely(!str || !limit_in))
		return false;

	size_t limit = strnlen(str, limit_in);
	if (unlikely(!limit))
		return false;

	if (types_only) {
		struct ksu_ctx_type t = ksu_extract_ctx_type(str, limit);
		bool matched = false;

		{ // scope++
			struct ksu_hide_buf *type_buf __cleanup(ksu_selinux_hide_put_buf) = ksu_selinux_hide_get_buf(&ksu_hide_type_list);
			matched = ksu_type_in_list(t, type_buf);
		} // scope--

		ksu_invalidate_type_cond(t, matched);
		return matched;
	}

	char *p1 = str;
	size_t rem = limit;
	while (rem && (*p1 == ' ' || *p1 == '\t')) {
		p1++;
		rem--;
	}

	const char *space = rem ? __builtin_memchr(p1, ' ', rem) : nullptr;
	size_t tok1_len = space ? (size_t)(space - p1) : rem;
	struct ksu_ctx_type t1 = ksu_extract_ctx_type(p1, tok1_len);

	struct ksu_ctx_type t2 = { nullptr, 0 };
	if (space) {
		char *p2 = (char *)(space + 1);
		size_t rem2 = rem - tok1_len - 1;
		while (rem2 && (*p2 == ' ' || *p2 == '\t')) {
			p2++;
			rem2--;
		}
		const char *space2 = rem2 ? __builtin_memchr(p2, ' ', rem2) : nullptr;
		size_t tok2_len = space2 ? (size_t)(space2 - p2) : rem2;
		t2 = ksu_extract_ctx_type(p2, tok2_len);
	}

	bool matched1 = false;
	bool matched2 = false;

	{ // scope++
		struct ksu_hide_buf *type_buf __cleanup(ksu_selinux_hide_put_buf) = ksu_selinux_hide_get_buf(&ksu_hide_type_list);
		matched1 = ksu_type_in_list(t1, type_buf);
		matched2 = ksu_type_in_list(t2, type_buf);
	} // scope--

	{ // scope++
		struct ksu_hide_buf *rule_buf __cleanup(ksu_selinux_hide_put_buf) = ksu_selinux_hide_get_buf(&ksu_hide_rule_list);
		matched2 |= ksu_rule_in_list(t1, t2, rule_buf);
	} // scope--

	ksu_invalidate_type_cond(t1, matched1);
	ksu_invalidate_type_cond(t2, matched2);
	return matched1 || matched2;
}

#endif
