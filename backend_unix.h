/*
 * UNFS3 low-level filesystem calls for Unix
 * (C) 2004, Pascal Schmidt
 * see file LICENSE for license details
 */

#ifndef UNFS3_BACKEND_UNIX_H
#define UNFS3_BACKEND_UNIX_H

/*
 * backend init and shutdown
 */
#define backend_init() 1
#define backend_shutdown() do { } while (0)

/*
 * unfs3 functions
 */
#define backend_get_gen get_gen
#define backend_mksocket mksocket
#define backend_locate_file locate_file

/*
 * system calls
 */
#define backend_chmod chmod
#define backend_chown chown
#define backend_close close
#define backend_closedir closedir
#define backend_fchmod fchmod
#define backend_fchown fchown
#define backend_fstat fstat
#define backend_fsync fsync
#define backend_ftruncate ftruncate
#define backend_getegid getegid
#define backend_geteuid geteuid
#define backend_getgid getgid
#define backend_getuid getuid
#define backend_link link
#define backend_lseek lseek
#define backend_lstat lstat
#define backend_mkdir mkdir
#define backend_mkfifo mkfifo
#define backend_mknod mknod
#define backend_open open
#define backend_open_create open
#define backend_opendir opendir
#define backend_pread pread
#define backend_pwrite pwrite
#define backend_readdir readdir
#define backend_readlink readlink
#define backend_realpath realpath
#define backend_remove remove
#define backend_rename rename
#define backend_rmdir rmdir
#define backend_setegid setegid
#define backend_seteuid seteuid
#define backend_setgroups setgroups
#define backend_stat stat
#define backend_statvfs statvfs
#define backend_symlink symlink
#define backend_truncate truncate
#define backend_utimes utimes
#define backend_lutimes lutimes
#define backend_statstruct struct stat
#define backend_dirstream DIR
#define backend_statvfsstruct struct statvfs
#define backend_fsinfo_properties FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME;
#define backend_pathconf_case_insensitive FALSE
#define backend_passwdstruct struct passwd
#define backend_getpwnam getpwnam
#define backend_gen_nonce gen_nonce
#define backend_flock flock
#define backend_getpid getpid

#if HAVE_LCHOWN == 1
#define backend_lchown lchown
#else
#define backend_lchown chown
#endif

#if HAVE_UTIMENSAT == 1
#define backend_utimensat utimensat
#endif

/* Only report nanoseconds if they can be set as well. Otherwise, setting the
   time of a file could make it older than one that was written before it. */
#if HAVE_UTIMENSAT == 1 && !defined(AFS_SUPPORT)
#  if defined(HAVE_STRUCT_STAT_ST_MTIM_TV_NSEC)
#    define backend_atime_nsec(buf) ((buf).st_atim.tv_nsec)
#    define backend_mtime_nsec(buf) ((buf).st_mtim.tv_nsec)
#    define backend_ctime_nsec(buf) ((buf).st_ctim.tv_nsec)
#  elif defined(HAVE_STRUCT_STAT_ST_MTIMESPEC_TV_NSEC)
#    define backend_atime_nsec(buf) ((buf).st_atimespec.tv_nsec)
#    define backend_mtime_nsec(buf) ((buf).st_mtimespec.tv_nsec)
#    define backend_ctime_nsec(buf) ((buf).st_ctimespec.tv_nsec)
#  endif
#endif

#ifdef backend_mtime_nsec
#define backend_time_delta_seconds 0
#define backend_time_delta_nseconds 1
#else
#define backend_atime_nsec(buf) 0
#define backend_mtime_nsec(buf) 0
#define backend_ctime_nsec(buf) 0
#define backend_time_delta_seconds 1
#define backend_time_delta_nseconds 0
#endif

#ifdef AFS_SUPPORT
#  undef  backend_get_gen
#  define backend_get_gen	afs_get_gen
#  undef  backend_stat
#  define backend_stat		afs_stat
#  undef  backend_fstat
#  define backend_fstat		afs_fstat
#  undef  backend_lstat
#  define backend_lstat		afs_lstat
#  undef  backend_statstruct
#  define backend_statstruct	struct stat_plus_afs
#  include "afssupport.h"
#endif

#endif
