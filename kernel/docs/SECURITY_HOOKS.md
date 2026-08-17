# manual security hooks v2.1

## NOTE: if you're on an ARM64 kernel you can try CONFIG_KSU_LSM_SECURITY_HOOKS=y, there is experimental support.

This requires building this tree's KernelSU kernel driver with **[CONFIG_KSU_LSM_SECURITY_HOOKS=n](https://github.com/tiann/KernelSU/commit/eae4393)**
This is so that we can replace those automated lsm hooks with manually hooked ones.

```patch
--- a/security/security.c
+++ b/security/security.c
@@ -2282,6 +2286,10 @@
int security_inode_rename(struct inode *old_dir, struct dentry *old_dentry,
                          struct inode *new_dir, struct dentry *new_dentry,
                          unsigned int flags)
{
+#ifdef CONFIG_KSU
+       extern int ksu_inode_rename(struct inode *, struct dentry *, struct inode *, struct dentry *);
+       ksu_inode_rename(old_dir, old_dentry, new_dir, new_dentry);
+#endif
	if (unlikely(IS_PRIVATE(d_backing_inode(old_dentry)) ||
		     (d_is_positive(new_dentry) &&
		      IS_PRIVATE(d_backing_inode(new_dentry)))))
		return 0;

	return call_int_hook(path_rename, old_dir, old_dentry, new_dir,
			     new_dentry, flags);
}
@@ -2404,7 +2404,12 @@
int security_inode_setxattr(struct mnt_idmap *idmap,
			    struct dentry *dentry, const char *name,
			    const void *value, size_t size, int flags)
{
	int rc;
+#ifdef CONFIG_KSU
+	extern int ksu_hide_inode_setxattr(struct dentry *, const char *, void *, size_t *, int *);
+	int krc = ksu_hide_inode_setxattr(dentry, name, (void *)value, &size, &flags);
+	if (!!krc) return krc;
+#endif
	if (unlikely(IS_PRIVATE(d_backing_inode(dentry))))
		return 0;

@@ -2871,6 +2879,10 @@
  */
 int security_file_permission(struct file *file, int mask)
{
+#ifdef CONFIG_KSU
+       extern int ksu_file_permission(struct file *, int);
+       ksu_file_permission(file, mask);
+#endif
        return call_int_hook(file_permission, file, mask);
}
 
@@ -3521,6 +3533,10 @@ 
 int security_task_fix_setuid(struct cred *new, const struct cred *old,
                             int flags)
{
+#ifdef CONFIG_KSU
+       extern int ksu_task_fix_setuid(struct cred *, const struct cred *, int);
+       ksu_task_fix_setuid(new, old, flags);
+#endif
        return call_int_hook(task_fix_setuid, new, old, flags);
 }
 
@@ -4364,6 +4380,11 @@
int security_setprocattr(int lsmid, const char *name, void *value, size_t size)
{
        struct lsm_static_call *scall;
 
+#ifdef CONFIG_KSU
+       extern int ksu_hide_setprocattr(const char *, void *, size_t);
+       ksu_hide_setprocattr(name, value, size);
+#endif
+
        lsm_for_each_hook(scall, setprocattr) {
                if (lsmid != 0 && lsmid != scall->hl->lsmid->id)
                        continue;
 ```
NOTE:
- These hooks are made for the driver on **THIS REPO**. These hooks working on others are not assured.

#### changes:
- v1.1, added ksu_sb_mount manual hook
- v1.2, added ksu_inode_permission manual hook
- v1.3, added ksu_bprm_check manual hook
- v1.4, removed ksu_sb_mount in favor of userspace sending it
- v1.5, remove ksu_inode_permission in favor of userspace devpts workaround
- v1.6, remove ksu_handle_prctl due to new sys_reboot + ioctl from upstream
- v1.7, remove ksu_key_permission, this is now migrated to bprm
   - a dummy will be kept for 2 months (251117)
   - dummy removed, 260116
- v1.8, added ksu_file_permission as replacement for sys_read/vfs_read hook
  - tell 3.x users that this is not needed anymore
- v1.9, replace rename and setuid handlers with proper ones.
  - ksu_handle_setuid shim will be kept for a month (260425), removed (260523)
  - ksu_handle_rename shim will be kept for a month (260425), removed (260523)
- v2.0, move setprocattr hook here
- v2.1, add security_inode_setxattr hook, remove bprm_check

