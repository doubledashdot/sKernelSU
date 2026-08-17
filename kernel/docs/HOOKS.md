# scope-minimized manual hooks v2.3

This refactors original KSU hooks to replace deep kernel function hooks with targeted hooks.
This backports KernelSU [pr#1657](https://github.com/tiann/KernelSU/pull/1657) and having [pr#2084](https://github.com/tiann/KernelSU/pull/2084) elements (32-bit sucompat).
It reduces the scope of kernel function interception and still maintains full fucntionality.

### READ THIS FIRST:
- If you're somehow building for 6.8+ **NON-ARM64** make sure to also apply: https://github.com/backslashxx/KernelSU/issues/7
- if you're on a custom rom and wants to hide adb root on selinuxfs, install [this ksu module](https://github.com/backslashxx/small_module)
- on **ARM / ARM64**, enable **CONFIG_KSU_TAMPER_SYSCALL_TABLE=y** and **SKIP ALL** manual hooks.
- on **4.4+ ARM64**, enable **CONFIG_KSU_HACK_ARM64_BRANCH_LINK=y** and **SKIP ALL** these manual hooks.
- for more info, check **Kconfig**.

## 🟢 execve hook 
- for sucompat
- **choose one** which suits your kernel version
- if you have shit backported, use the hook similar to what's in your kernel.

<details>
  <summary>show patch/diff (3.19+ via do_execveat_common)</summary>
  
```patch
--- a/fs/exec.c
+++ b/fs/exec.c
@@ -1728,6 +1728,11 @@	 
/*
 * sys_execve() executes a new program.
 */
static int do_execveat_common(int fd, struct filename *filename,
			      struct user_arg_ptr argv,
			      struct user_arg_ptr envp,
			      int flags)
{
	char *pathbuf = NULL;
	struct linux_binprm *bprm;
	struct file *file;
	struct files_struct *displaced;
	int retval;

+#ifdef CONFIG_KSU
+	extern int ksu_handle_execveat(int *, struct filename **, void *, void *, int *);
+	ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);
+#endif

	if (IS_ERR(filename))
		return PTR_ERR(filename);

	/*
	 * We move the actual failure in case of RLIMIT_NPROC excess from
```

</details>

<details>
  <summary>show patch/diff (3.19+ via __do_execve_file)</summary>
  
```patch
--- fs/exec.c
+++ fs/exec.c
@@ -1921,11 +1921,20 @@
 
/*
 * sys_execve() executes a new program.
 */
static int __do_execve_file(int fd, struct filename *filename,
			    struct user_arg_ptr argv,
			    struct user_arg_ptr envp,
			    int flags, struct file *file)
{
	char *pathbuf = NULL;
	struct linux_binprm *bprm;
	struct files_struct *displaced;
	int retval;

+#ifdef CONFIG_KSU
+	extern int ksu_handle_execveat(int *, struct filename **, void *, void *, int *);
+	ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);
+#endif
+
	if (IS_ERR(filename))
		return PTR_ERR(filename);

	/*
```

</details>

<details>
  <summary>show patch/diff (3.18, via do_execve_common)</summary>

- for 3.18, we can repurpose upstream's do_execveat_common hook for do_execve_common
- no sys_execveat on <= 3.18, so this makes sense instead of hooking sys_execve + compat_sys_execve
- take note: **struct filename \*filename**
```patch
--- a/fs/exec.c
+++ b/fs/exec.c
/*
 * sys_execve() executes a new program.
 */
static int do_execve_common(struct filename *filename,
				struct user_arg_ptr argv,
				struct user_arg_ptr envp)
{
	struct linux_binprm *bprm;
	struct file *file;
	struct files_struct *displaced;
	int retval;

+#ifdef CONFIG_KSU
+	extern int ksu_handle_execveat(int *, struct filename **, void *, void *, int *);
+	ksu_handle_execveat((int *)AT_FDCWD, &filename, &argv, &envp, NULL);
+#endif
+
	if (IS_ERR(filename))
		return PTR_ERR(filename);

	/*
	 * We move the actual failure in case of RLIMIT_NPROC excess from
	 * set*uid() to execve() because too many poorly written programs
 ```
</details>

<details>
  <summary>show patch/diff (3.0 - 3.10, via do_execve_common)</summary>

- for <= 3.10, this repo provides a handler for do_execve_common
- no sys_execveat on <= 3.18, so this makes sense instead of hooking sys_execve + compat_sys_execve
- take note: **const char \*filename**
```patch
--- a/fs/exec.c
+++ b/fs/exec.c
@@ -1615,6 +1615,12 @@ 
/*
 * sys_execve() executes a new program.
 */
static int do_execve_common(const char *filename,
				struct user_arg_ptr argv,
				struct user_arg_ptr envp)
{
	struct linux_binprm *bprm;
	struct file *file;
	struct files_struct *displaced;
	bool clear_in_exec;
	int retval;
	const struct cred *cred = current_cred();
+
+#ifdef CONFIG_KSU
+	extern int ksu_legacy_execve_sucompat(const char **, void *, void *);
+	ksu_legacy_execve_sucompat(&filename, (void *)&argv, (void *)&envp);
+#endif
+
	/*
	 * We move the actual failure in case of RLIMIT_NPROC excess from
	 * set*uid() to execve() because too many poorly written programs
 ```
</details>

## 🟢 sys_faccessat hook
- for sucompat
- from original guide
- hook **sys_faccessat** even if you have do_faccessat, this is for scope minimization.
- if you have shit backported, use the hook similar to what's in your kernel.

<details>
  <summary>show patch/diff (5.10+)</summary>
  
```patch
--- a/fs/open.c
+++ b/fs/open.c
@@ -483,6 +483,10 @@
 
 SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)
 {
+#ifdef CONFIG_KSU
+	extern int ksu_handle_faccessat(int *, const char __user **, int *, int *);
+	ksu_handle_faccessat(&dfd, &filename, &mode, NULL);
+#endif
 	return do_faccessat(dfd, filename, mode, 0);
 }
```
</details>
<details>
  <summary>show patch/diff (4.19+)</summary>
  
```patch
--- a/fs/open.c
+++ b/fs/open.c
@@ -483,6 +483,10 @@
 
 SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)
 {
+#ifdef CONFIG_KSU
+	extern int ksu_handle_faccessat(int *, const char __user **, int *, int *);
+	ksu_handle_faccessat(&dfd, &filename, &mode, NULL);
+#endif
 	return do_faccessat(dfd, filename, mode);
 }
```
</details>
<details>
  <summary>show patch/diff (4.14 and older)</summary>
  
```patch
--- a/fs/open.c
+++ b/fs/open.c
/*
 * access() needs to use the real uid/gid, not the effective uid/gid.
 * We do this by temporarily clearing all FS-related capabilities and
 * switching the fsuid/fsgid around to the real ones.
 */
SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)
{
	const struct cred *old_cred;
	struct cred *override_cred;
	struct path path;
	struct inode *inode;
	int res;
	unsigned int lookup_flags = LOOKUP_FOLLOW;
 
+#ifdef CONFIG_KSU
+	extern int ksu_handle_faccessat(int *, const char __user **, int *, int *);
+	ksu_handle_faccessat(&dfd, &filename, &mode, NULL);
+#endif
+
 	if (mode & ~S_IRWXO)	/* where's F_OK, X_OK, W_OK, R_OK? */
 		return -EINVAL;
 
```
</details>

## 🟢 sys_newfstatat hook
- for sucompat
- scope minimized
- you now have to hook **sys_newfstatat**, instead of vfs_statx()
- optionally hook **sys_fstatat64** if 32-bit su is needed.


<details>
  <summary>show patch/diff</summary>
  
```patch
--- a/fs/stat.c
+++ b/fs/stat.c
@@ -371,6 +371,11 @@ 
#if !defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_SYS_NEWFSTATAT)
SYSCALL_DEFINE4(newfstatat, int, dfd, const char __user *, filename,
		struct stat __user *, statbuf, int, flag)
{
	struct kstat stat;
	int error;

+#ifdef CONFIG_KSU
+	extern int ksu_handle_stat(int *, const char __user **, int *);
+	ksu_handle_stat(&dfd, &filename, &flag);
+#endif

	error = vfs_fstatat(dfd, filename, &stat, flag);
	if (error)
		return error;
	return cp_new_stat(&stat, statbuf);
}
#endif

@@ -515,6 +520,11 @@
SYSCALL_DEFINE4(fstatat64, int, dfd, const char __user *, filename,
		struct stat64 __user *, statbuf, int, flag)
{
	struct kstat stat;
	int error;

+#ifdef CONFIG_KSU // for 32-bit
+	extern int ksu_handle_stat(int *, const char __user **, int *);
+	ksu_handle_stat(&dfd, &filename, &flag);
+#endif

	error = vfs_fstatat(dfd, filename, &stat, flag);
	if (error)
		return error;
	return cp_new_stat64(&stat, statbuf);
}
```

</details>

## 🟢 sys_newfstat ret_hook 
- needed for Android 16 and newer
- introduced upstream by [kernel: ksud: Refine rc injection, fix issue of Android Canary 2601](https://github.com/tiann/KernelSU/commit/df640917d11dd0eff1b34ea53ec3c0dc49667002)- 
- go to fs/stat.c and hook newfstat before it returns
- optionally hook **sys_fstat64** for 32-bit, 32-on-64. (likely not needed though)
- **DO NOT** WORRY about **#pragma GCC**, this also works on Clang.

<details>
  <summary>show patch/diff</summary>
  
```patch
diff --git a/fs/stat.c b/fs/stat.c
--- a/fs/stat.c
+++ b/fs/stat.c
@@ -386,6 +392,14 @@ 
SYSCALL_DEFINE2(newfstat, unsigned int, fd, struct stat __user *, statbuf)
{
	struct kstat stat;
	int error = vfs_fstat(fd, &stat);

	if (!error)
		error = cp_new_stat(&stat, statbuf);

+#if defined(CONFIG_KSU) && !defined(CONFIG_KSU_KPROBES_KSUD)
+#pragma GCC diagnostic push
+#pragma GCC diagnostic ignored "-Wdeclaration-after-statement"
+	extern void ksu_handle_newfstat_ret(unsigned int *, struct stat __user **);
+	ksu_handle_newfstat_ret(&fd, &statbuf);
+#pragma GCC diagnostic pop
+#endif
+
	return error;
}
 
@@ -506,6 +520,14 @@
SYSCALL_DEFINE2(fstat64, unsigned long, fd, struct stat64 __user *, statbuf)
{
	struct kstat stat;
	int error = vfs_fstat(fd, &stat);

	if (!error)
		error = cp_new_stat64(&stat, statbuf);

+#if defined(CONFIG_KSU) && !defined(CONFIG_KSU_KPROBES_KSUD) // for 32-bit
+#pragma GCC diagnostic push
+#pragma GCC diagnostic ignored "-Wdeclaration-after-statement"
+	extern void ksu_handle_fstat64_ret(unsigned long *, struct stat64 __user **);
+	ksu_handle_fstat64_ret(&fd, &statbuf);
+#pragma GCC diagnostic pop
+#endif
+
	return error;
}
```
</details>

## 🟢 sys_reboot hook 
- this is needed by new KernelSU supercall introduced at 12143
- just go to where sys_reboot is and hook right on its entry.

<details>
  <summary>show patch/diff (3.18+)</summary>
  
```patch
--- a/kernel/reboot.c
+++ b/kernel/reboot.c
@@ -284,6 +284,11 @@ 
SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,
		void __user *, arg)
{
	struct pid_namespace *pid_ns = task_active_pid_ns(current);
	char buffer[256];
	int ret = 0;

+#if defined(CONFIG_KSU) && !defined(CONFIG_KSU_KPROBES_KSUD)
+	extern int ksu_handle_sys_reboot(int, int, unsigned int, void __user **);
+	ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);
+#endif

	/* We only trust the superuser with rebooting the system. */
	if (!ns_capable(pid_ns->user_ns, CAP_SYS_BOOT))
		return -EPERM;
```

</details>

<details>
  <summary>show patch/diff (3.0~3.10)</summary>
  
```patch
--- a/kernel/sys.c
+++ b/kernel/sys.c
@@ -463,6 +463,11 @@ 
  *
  * reboot doesn't sync: do that yourself before calling this.
  */
SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,
		void __user *, arg)
{
	struct pid_namespace *pid_ns = task_active_pid_ns(current);
	char buffer[256];
	int ret = 0;
 
+#if defined(CONFIG_KSU) && !defined(CONFIG_KSU_KPROBES_KSUD)
+	extern int ksu_handle_sys_reboot(int, int, unsigned int, void __user **);
+	ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);
+#endif
+
 	/* We only trust the superuser with rebooting the system. */
 	if (!ns_capable(pid_ns->user_ns, CAP_SYS_BOOT))
 		return -EPERM;
```
</details>

## 🟡 policy_rwlock 
- this is **OPTIONAL**, nice to have but **NOT** required.
- ‼️ mostly only for 3.0 ~ 4.9, maybe 4.14
- most 4.14 kernels does **NOT** need this though (due to selinux_state backported by ACK)
- if you can't find it or too lazy don't bother with it
- basically you just remove "static" on policy_rwlock's definition

<details>
  <summary>show patch/diff</summary>
  
```patch
--- a/security/selinux/ss/services.c
+++ b/security/selinux/ss/services.c
@@ -74,7 +74,7 @@
 int selinux_android_netlink_route;
 int selinux_policycap_netpeer;
 int selinux_policycap_openperm;
 
-static DEFINE_RWLOCK(policy_rwlock);
+DEFINE_RWLOCK(policy_rwlock);
 
 static struct sidtab sidtab;
 struct policydb policydb;
```

</details>

## 🟡 slow_avc_audit 
- this is **OPTIONAL**
- **NOT needed on ARM64**
- mostly only for ARM32 and can be handled on userspace
- this is not a standard ksu feature, but its here if you want it


<details>
  <summary>show patch/diff</summary>

```patch

--- a/security/selinux/avc.c
+++ b/security/selinux/avc.c
/* This is the slow part of avc audit with big stack footprint */
noinline int slow_avc_audit(struct selinux_state *state,
			    u32 ssid, u32 tsid, u16 tclass,
			    u32 requested, u32 audited, u32 denied, int result,
			    struct common_audit_data *a,
			    unsigned int flags)
{
	struct common_audit_data stack_data;
	struct selinux_audit_data sad;

+#if defined(CONFIG_KSU) && !defined(CONFIG_KPROBES)
+	extern void ksu_slow_avc_audit(u32 *);
+	ksu_slow_avc_audit(&tsid);
+#endif
	if (!a) {
		a = &stack_data;
		a->type = LSM_AUDIT_DATA_NONE;

```
</details>

<br>

### 😶‍🌫️ optimization tip
- if you're using recent **Clang** and using **FULL LTO**, you can try to hint the optimizer to inline the hooks 
- this is hit and miss but if it works, you get better optimization

<details>
  <summary>Examples</summary>

```patch 
 #ifdef CONFIG_KSU
 	extern int ksu_handle_execveat(int *, struct filename **, void *, void *, int *);
-	ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);
+	[[clang::always_inline]] ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);
 #endif
```

```patch 
 #ifdef CONFIG_KSU
 	extern int ksu_handle_faccessat(int *, const char __user **, int *, int *);
-	ksu_handle_faccessat(&dfd, &filename, &mode, NULL);
+	[[clang::always_inline]] ksu_handle_faccessat(&dfd, &filename, &mode, NULL);
 #endif
```

```patch 
 #ifdef CONFIG_KSU
 	extern int ksu_handle_stat(int *, const char __user **, int *);
-	ksu_handle_stat(&dfd, &filename, &flag);
+	[[clang::always_inline]] ksu_handle_stat(&dfd, &filename, &flag);
 #endif
```
</details>

<br>


##
##### Revisions
- v1.1, add ksu_handle_compat_execve_ksud for 32-on-64 usecase, deprecate do_execve hooking.
- v1.2, deprecate devpts hooking
- v1.3, add is_ksu_transition handler (selinux "hook")
  - 250611, edit: remove "ksu_execveat_hook" check for selinux hook
  - reported by @edenadversary
- v1.4, multiple changes
  - add walk_component for UL
  - mark sucompat hooks as `__attribute__((hot, always_inline))`
     - ksu_handle_execve_sucompat, ksu_handle_faccessat, ksu_handle_stat
     - 250612, edit: remove always_inline for old compiler compatibility.
- v1.5, multiple changes
  - deprecate execve_ksud handlers in favor of LSM hooking
  - edit walk_component for 3.10 for clarity.
  - add `ksu_legacy_execve_sucompat` for do_execve_common as another option for 3.0~3.10
  - add `getname_flags` handlers and hooks
  - added hybridization notes
      - 250922, kprobe support added for sys_read and input_event
      - 250925, kprobe replacement for selinux_hook
      - 250925, added cold attribute to sys_read and input_event
  - added vfs_statx >= 5.18 handler documentation
  - remove old commit links, people are likely smart enough to look for them anyway
- v1.6, sys_reboot hook for new supercall
  - 251123, added a kthread flag for walk_component's check
- v1.7, deprecate sys_read / vfs_read
  - this has been migrated to security_file_permission LSM
    -  [kernel: ksud: migrate ksu_install_rc_hook to security_file_permission LSM](https://github.com/tiann/KernelSU/commit/2aa0f58873ae2e8535eff94cddd617c8f4f5a048)
  - dummies will be kept for two months (260101), removed 260301
- v1.8, deprecate input_hook
  - deprecate input hook in favor of a real input handler
    - [kernel: ksud: replace input hook with an input handler
](https://github.com/backslashxx/KernelSU/commit/afcdb440eeae7afb22ade822dea050eeafc61318)
  - dummies will be kept for two months (260108), removed 260308
  - post about CONFIG_KSU_TAMPER_SYSCALL_TABLE=y
- v1.9, multiple changes
  - deprecate is_ksu_transition
    - this is now deprecated in favor of escaping ksud exec by init to root
    - dummies will be kept for two months (260114)   , removed 260314
  - add sys_newfstat ret hook
  - deprecate walk_component "hook" after fixing deadlocks
    - [kernel: throne_tracker: fixup deadlocks on iterate_dir](https://github.com/tiann/KernelSU/commit/7958cd058b773880219afa550f2317aba4659530)
- v2.0, multiple changes
  - tell about optional policy rwlock's exposure
  - deprecate getname_flags handlers 
  - move "expose selinux_ops" here
  - remove sys_execve hooking from suggestions, to lessen confusion
  - tweak ksu_legacy_execve_sucompat a little
  - mark selinux_ops exposure as optional
  - proper guards for newfstat_ret and sys_reboot hooks to prevent double hooking
- v2.1, multiple changes
  - add execve handling for k7.0
    - NOTE: kexecve was considered, but sys_execve is much more assured going forward https://github.com/tiann/KernelSU/commit/0b106c755568fbc6411f98c9c9ad8d8b0e270df5
  - add selinux_hide handlers
  - add selinux_setprocattr handler
  - deprecate selinux_setprocattr for < 6.8, we just unhook it on LSM instead
  - deprecate selinux_ops exposure, scanner is pretty reliable already
  - move ksu_hide_setprocattr to manual security hooks
  - break selinux_hide to selinux_transaction_write and slow_avc_audit
- v2.2, deprecate selinux_hide hooks
  - [we hijack selinuxfs f_op instead](https://github.com/tiann/KernelSU/commit/0b1482b24cfb5e9cb104af47e40335feb3643c21)
  - ksu_sel_write_context on selinux_transaction_write manual hook will be kept in a month (260520)
  - yes basically, v2.2 is same as 2.0
- v2.3, move execve hooks to do_execveat_common
  - literally just like official hook on this part.
  - this is due to A17 QPR2 actually using execveat now.
  - restructured hooks a little
 - added optimization tip (261015)

