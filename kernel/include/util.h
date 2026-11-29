#ifndef __KSU_H_UTIL
#define __KSU_H_UTIL

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 19, 0) // ksyscall start
#if defined(__aarch64__)
#define KSU_SYS_PREFIX(name) __arm64_sys_##name
#elif defined(__x86_64__)
#define KSU_SYS_PREFIX(name) __x64_sys_##name
#elif defined(__riscv)
#define KSU_SYS_PREFIX(name) __riscv_sys_##name
#elif defined(__arm__)
#define KSU_SYS_PREFIX(name) sys_##name
#else // wire up your arch here.
static_assert(1 == 0, "Unsupported architecture!");
#define KSU_SYS_PREFIX(name) sys_##name
#endif

/**
 * ksyscall: call syscalls from kernelspace
 * - tries to copy unistd's syscall()
 *
 * usage: ksyscall(close, fd);
 */
#define __ksyscall(name, a, b, c, d, e, f) ({				\
	extern long KSU_SYS_PREFIX(name)(const struct pt_regs *);	\
	struct pt_regs __ksu_regs = { 0 };				\
	PT_REGS_SYSCALL_PARM1(&__ksu_regs) = (unsigned long)(a);	\
	PT_REGS_PARM2(&__ksu_regs) = (unsigned long)(b);		\
	PT_REGS_PARM3(&__ksu_regs) = (unsigned long)(c);		\
	PT_REGS_SYSCALL_PARM4(&__ksu_regs) = (unsigned long)(d);	\
	PT_REGS_PARM5(&__ksu_regs) = (unsigned long)(e);		\
	PT_REGS_PARM6(&__ksu_regs) = (unsigned long)(f);		\
	(long)KSU_SYS_PREFIX(name)(&__ksu_regs);			\
})

// https://elixir.bootlin.com/musl/v1.2.6/source/src/internal/syscall.h#L45
#define ksyscall_0(name) __ksyscall(name, 0, 0, 0, 0, 0, 0)
#define ksyscall_1(name, a) __ksyscall(name, a, 0, 0, 0, 0, 0)
#define ksyscall_2(name, a, b) __ksyscall(name, a, b, 0, 0, 0, 0)
#define ksyscall_3(name, a, b, c) __ksyscall(name, a, b, c, 0, 0, 0)
#define ksyscall_4(name, a, b, c, d) __ksyscall(name, a, b, c, d, 0, 0)
#define ksyscall_5(name, a, b, c, d, e) __ksyscall(name, a, b, c, d, e, 0)
#define ksyscall_6(name, a, b, c, d, e, f) __ksyscall(name, a, b, c, d, e, f)

#else /* < 4.19 */

#define KSU_SYS_PREFIX(name) sys_##name

#define ksyscall_0(name) ({						\
	extern typeof(KSU_SYS_PREFIX(name)) KSU_SYS_PREFIX(name);	\
	(long)KSU_SYS_PREFIX(name)();					\
})

#define ksyscall_1(name, a) ({						\
	extern typeof(KSU_SYS_PREFIX(name)) KSU_SYS_PREFIX(name);	\
	(long)KSU_SYS_PREFIX(name)(a);					\
})

#define ksyscall_2(name, a, b) ({					\
	extern typeof(KSU_SYS_PREFIX(name)) KSU_SYS_PREFIX(name);	\
	(long)KSU_SYS_PREFIX(name)(a, b);				\
})

#define ksyscall_3(name, a, b, c) ({					\
	extern typeof(KSU_SYS_PREFIX(name)) KSU_SYS_PREFIX(name);	\
	(long)KSU_SYS_PREFIX(name)(a, b, c);				\
})

#define ksyscall_4(name, a, b, c, d) ({					\
	extern typeof(KSU_SYS_PREFIX(name)) KSU_SYS_PREFIX(name);	\
	(long)KSU_SYS_PREFIX(name)(a, b, c, d);				\
})

#define ksyscall_5(name, a, b, c, d, e) ({				\
	extern typeof(KSU_SYS_PREFIX(name)) KSU_SYS_PREFIX(name);	\
	(long)KSU_SYS_PREFIX(name)(a, b, c, d, e);			\
})

#define ksyscall_6(name, a, b, c, d, e, f) ({				\
	extern typeof(KSU_SYS_PREFIX(name)) KSU_SYS_PREFIX(name);	\
	(long)KSU_SYS_PREFIX(name)(a, b, c, d, e, f);			\
})

#endif /* < 4.19 */

#define __ksyscall_arg_n(_1, _2, _3, _4, _5, _6, _7, N, ...) N
#define __ksyscall_count_args(...) __ksyscall_arg_n(__VA_ARGS__, 6, 5, 4, 3, 2, 1, 0)
#define __ksyscall_concat(a, b) a##b
#define __ksyscall_exp(func, arg) __ksyscall_concat(func, arg)
#define ksyscall(...) __ksyscall_exp(ksyscall_, __ksyscall_count_args(__VA_ARGS__))(__VA_ARGS__)

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 4, 0)
static void __user *userspace_stack_buffer(const void *d, size_t len)
{
	// To avoid having to mmap a page in userspace, just write below the stack
	// pointer.
	char __user *p = (void __user *)current_user_stack_pointer() - len;

	return copy_to_user(p, d, len) ? NULL : p;
}
#else
static void __user *userspace_stack_buffer(const void *d, size_t len)
{
	if (!current->mm)
		return nullptr;

	volatile unsigned long start_stack = current->mm->start_stack;
	unsigned int step = 32;
	
start_loop:;
	char __user *p = (void __user *)(start_stack - step - len);

	if (IS_ENABLED(CONFIG_KSU_DEBUG))
		pr_info("%s: start_stack: %lx p: %lx len: %zu\n", __func__, start_stack, (unsigned long)p, len );

	if (!copy_to_user(p, d, len))
		return p;

	step = step + step;

	if (step <= 2048)
		goto start_loop;

	return nullptr;
}
#endif

#define ksu_close_fd(fd) ({ ksyscall(close, fd); })

static inline struct file *ksu_filp_open_nonotify(const char *path, int flags)
{
	struct path p;
	struct file *f;
	int ret;
	ret = kern_path(path, (flags & O_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &p);
	if (ret) {
		return ERR_PTR(ret);
	}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
	f = dentry_open_nonotify(&p, flags, current_cred());
#else
	f = dentry_open(&p, flags | __FMODE_NONOTIFY, current_cred());
#endif

	path_put(&p);
	return f;
}

// tiann (#4000)
// check kernel/Makefile#L35
#if 0

// below will be removed in v3.3.1+64 and above

/* https://github.com/doubledashdot/sKernelSU/actions/runs/46277078366 */

-- KDIR: /opt/ddk/kdir/android15-6.6
-- MDIR: /__w/sKernelSU/sKernelSU/kernel
-- KernelSU Manager package name: who.is.skye.kernalsu
-- KernelSU Manager signature size: 0x033b
-- KernelSU Manager signature hash: c371061b19d8c7d7d6133c6a9bafe198fa944e50c1b31c9d8daa8d7f1fc2d2d6
-- KernelSU/compat: iterate_dir found!
-- KernelSU/compat: f_op->read_iter found!
-- KernelSU/SuSFS: You have not integrated susfs in your kernel yet.
-- KernelSU/SuSFS: Read https://gitlab.com/simonpunk/susfs4ksu
  CC [M]  /__w/sKernelSU/sKernelSU/kernel/ksu.o
In file included from /__w/sKernelSU/sKernelSU/kernel/ksu.c:117:
/__w/sKernelSU/sKernelSU/kernel/supercall/perm.c:18:111: error: too many arguments to function call, expected 5, have 6

   18 |         return ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__LOAD_POLICY, NULL) == 0;
      |                ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~^~~~~
/opt/ddk/src/android15-6.6/include/linux/stddef.h:8:14: note: expanded from macro 'NULL'
    8 | #define NULL ((void *)0)
      |              ^~~~~~~~~~~
/__w/sKernelSU/sKernelSU/kernel/include/util.h:153:67: note: expanded from macro 'ksu_avc_has_perm_compat'
  153 | #define ksu_avc_has_perm_compat(...) avc_has_perm(&selinux_state, __VA_ARGS__)
      |                                      ~~~~~~~~~~~~                 ^~~~~~~~~~~
/opt/ddk/src/android15-6.6/security/selinux/include/avc.h:144:5: note: 'avc_has_perm' declared here
  144 | int avc_has_perm(u32 ssid, u32 tsid,
      |     ^            ~~~~~~~~~~~~~~~~~~~
  145 |                  u16 tclass, u32 requested,
      |                  ~~~~~~~~~~~~~~~~~~~~~~~~~~
  146 |                  struct common_audit_data *auditdata);
      |                  ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

/* https://github.com/doubledashdot/sKernelSU/actions/runs/46277586231/job/141392252597 */

 -- KDIR: /opt/ddk/kdir/android13-5.10
-- MDIR: /__w/sKernelSU/sKernelSU/kernel
-- KernelSU Manager package name: who.is.skye.kernalsu
-- KernelSU Manager signature size: 0x033b
-- KernelSU Manager signature hash: c371061b19d8c7d7d6133c6a9bafe198fa944e50c1b31c9d8daa8d7f1fc2d2d6
-- KernelSU/compat: iterate_dir found!
-- KernelSU/compat: f_op->read_iter found!
-- KernelSU/SuSFS: You have not integrated susfs in your kernel yet.
-- KernelSU/SuSFS: Read https://gitlab.com/simonpunk/susfs4ksu
  CC [M]  /__w/sKernelSU/sKernelSU/kernel/ksu.o
In file included from /__w/sKernelSU/sKernelSU/kernel/ksu.c:117:
/__w/sKernelSU/sKernelSU/kernel/supercall/perm.c:18:9: error: too few arguments to function call, expected 6, have 5
        return ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__LOAD_POLICY, NULL) == 0;
               ^~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
/__w/sKernelSU/sKernelSU/kernel/include/util.h:186:62: note: expanded from macro 'ksu_avc_has_perm_compat'
#define ksu_avc_has_perm_compat(...) avc_has_perm(__VA_ARGS__)
                                     ~~~~~~~~~~~~            ^
/opt/ddk/src/android13-5.10/security/selinux/include/avc.h:154:5: note: 'avc_has_perm' declared here
int avc_has_perm(struct selinux_state *state,
    ^

#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0) && defined(KSU_COMPAT_HAS_SELINUX_STATE)
#define ksu_avc_has_perm_compat(...) avc_has_perm(&selinux_state, __VA_ARGS__)
#else
#define ksu_avc_has_perm_compat(...) avc_has_perm(__VA_ARGS__)
#endif

#endif // __KSU_H_UTIL
