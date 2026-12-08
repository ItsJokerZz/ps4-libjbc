#include <stdarg.h>
#include <stdbool.h>
#include "libjbc.h"

#define EEXIST 17
#define EINVAL 22

int open(const char* path, int flags);
int close(int fd);

asm(
    ".text\n"
    "kexec:\n"
    "mov $11, %rax\n"
    "mov %rcx, %r10\n"
    "syscall\n"
    "ret\n"

    "k_get_td:\n"
    "mov %gs:0, %rax\n"
    "ret\n"

    "k_kcpy:\n"
    "mov %rdx, %rcx\n"
    "rep movsb\n"
    "ret\n"
);

void kexec(void* fn, void* args);
extern char k_get_td[];
extern char k_kcpy[];

static int k_kcall(void* td, uint64_t** uap)
{
    uint64_t* args = uap[1];

    args[0] = ((uint64_t(*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))args[0])(
        args[1], args[2], args[3], args[4], args[5], args[6]);

    return 0;
}

uint64_t jbc_krw_kcall(uint64_t fn, ...)
{
    va_list v;
    va_start(v, fn);

    uint64_t uap[7] = { fn, 0, 0, 0, 0, 0, 0 };

    for (int i = 1; i <= 6; i++)
        uap[i] = va_arg(v, uint64_t);

    va_end(v);

    kexec((void*)k_kcall, (void*)uap);

    return uap[0];
}

uintptr_t jbc_krw_get_td(void)
{
    return jbc_krw_kcall((uintptr_t)k_get_td);
}

static inline bool check_ptr(uintptr_t p, KmemKind kind)
{
    if (kind == USERSPACE)
        return p < 0x800000000000;
    else if (kind == KERNEL_HEAP)
        return p >= 0xffff800000000000 && p < 0xffffffff00000000;
    else if (kind == KERNEL_TEXT)
        return p >= 0xffffffff00000000 && p < 0xfffffffffffff000;
    else
        return false;
}

int jbc_krw_memcpy(uintptr_t dst, uintptr_t src, size_t sz, KmemKind kind)
{
    if (sz == 0)
        return 0;

    bool u1 = check_ptr(dst, USERSPACE) && check_ptr(dst + sz - 1, USERSPACE);
    bool ok1 = check_ptr(dst, kind) && check_ptr(dst + sz - 1, kind);
    bool u2 = check_ptr(src, USERSPACE) && check_ptr(src + sz - 1, USERSPACE);
    bool ok2 = check_ptr(src, kind) && check_ptr(src + sz - 1, kind);

    if (!((u1 || ok1) && (u2 || ok2)))
        return -1;

    if (u1 && u2)
        return -1;

    jbc_krw_kcall((uintptr_t)k_kcpy, dst, src, sz);

    return 0;
}

uint64_t jbc_krw_read64(uintptr_t p, KmemKind kind)
{
    uint64_t ans = 0;

    if (jbc_krw_memcpy((uintptr_t)&ans, p, sizeof(ans), kind))
        return -1;

    return ans;
}

int jbc_krw_write64(uintptr_t p, KmemKind kind, uintptr_t val)
{
    return jbc_krw_memcpy(p, (uintptr_t)&val, sizeof(val), kind);
}

asm(
    ".text\n"
    "open:\n"
    "mov $5, %rax\n"
    "mov %rcx, %r10\n"
    "syscall\n"
    "ret\n"

    "close:\n"
    "mov $6, %rax\n"
    "mov %rcx, %r10\n"
    "syscall\n"
    "ret\n"
);

static uintptr_t prison0 = 0;
static uintptr_t rootvnode = 0;

int jailbroken = 0;

static int resolve(void)
{
restart:;
    uintptr_t td = jbc_krw_get_td();
    uintptr_t proc = jbc_krw_read64(td + 8, KERNEL_HEAP);

    for (;;)
    {
        int pid = 0;

        if (jbc_krw_memcpy((uintptr_t)&pid, proc + 0xb0, sizeof(pid), KERNEL_HEAP))
            goto restart;

        if (pid == 1)
            break;

        uintptr_t proc2 = jbc_krw_read64(proc, KERNEL_HEAP);
        uintptr_t proc1 = jbc_krw_read64(proc2 + 8, KERNEL_HEAP);

        if (proc1 != proc)
            goto restart;

        proc = proc2;
    }

    uintptr_t pid1_ucred = jbc_krw_read64(proc + 0x40, KERNEL_HEAP);
    uintptr_t pid1_fd = jbc_krw_read64(proc + 0x48, KERNEL_HEAP);

    if (jbc_krw_memcpy((uintptr_t)&prison0, pid1_ucred + 0x30, sizeof(prison0), KERNEL_HEAP))
        return -1;

    if (jbc_krw_memcpy((uintptr_t)&rootvnode, pid1_fd + 0x18, sizeof(rootvnode), KERNEL_HEAP))
    {
        prison0 = 0;
        return -1;
    }

    return 0;
}

uintptr_t jbc_get_prison0(void)
{
    if (!prison0)
        resolve();

    return prison0;
}

uintptr_t jbc_get_rootvnode(void)
{
    if (!rootvnode)
        resolve();

    return rootvnode;
}

static inline int ppcopyout(void* u1, void* u2, uintptr_t k)
{
    return jbc_krw_memcpy((uintptr_t)u1, k, (uintptr_t)u2 - (uintptr_t)u1, KERNEL_HEAP);
}

static inline int ppcopyin(const void* u1, const void* u2, uintptr_t k)
{
    return jbc_krw_memcpy(k, (uintptr_t)u1, (uintptr_t)u2 - (uintptr_t)u1, KERNEL_HEAP);
}

int jbc_get_cred(struct jbc_cred* ans)
{
    uintptr_t td = jbc_krw_get_td();
    uintptr_t proc = jbc_krw_read64(td + 8, KERNEL_HEAP);
    uintptr_t ucred = jbc_krw_read64(proc + 0x40, KERNEL_HEAP);
    uintptr_t fd = jbc_krw_read64(proc + 0x48, KERNEL_HEAP);

    if (ppcopyout(&ans->uid, 1 + &ans->svuid, ucred + 4) ||
        ppcopyout(&ans->rgid, 1 + &ans->svgid, ucred + 20) ||
        ppcopyout(&ans->prison, 1 + &ans->prison, ucred + 0x30) ||
        ppcopyout(&ans->cdir, 1 + &ans->jdir, fd + 0x10) ||
        ppcopyout(&ans->sceProcType, 1 + &ans->sceProcCap, ucred + 88))
        return -1;

    return 0;
}

static int jbc_set_cred_internal(const struct jbc_cred* ans)
{
    uintptr_t td = jbc_krw_get_td();
    uintptr_t proc = jbc_krw_read64(td + 8, KERNEL_HEAP);
    uintptr_t ucred = jbc_krw_read64(proc + 0x40, KERNEL_HEAP);
    uintptr_t fd = jbc_krw_read64(proc + 0x48, KERNEL_HEAP);

    if (ppcopyin(&ans->uid, 1 + &ans->svuid, ucred + 4) ||
        ppcopyin(&ans->rgid, 1 + &ans->svgid, ucred + 20) ||
        ppcopyin(&ans->prison, 1 + &ans->prison, ucred + 0x30) ||
        ppcopyin(&ans->cdir, 1 + &ans->jdir, fd + 0x10) ||
        ppcopyin(&ans->sceProcType, 1 + &ans->sceProcCap, ucred + 88))
        return -1;

    return 0;
}

int jbc_jailbreak_cred(struct jbc_cred* ans)
{
    uintptr_t prison0 = jbc_get_prison0();

    if (!prison0)
        return -1;

    uintptr_t rootvnode = jbc_get_rootvnode();

    if (!rootvnode)
        return -1;

    ans->sceProcCap = 0xffffffffffffffff;
    ans->sceProcType = 0x3801000000000013;
    ans->sonyCred = 0xffffffffffffffff;

    ans->uid = ans->ruid = ans->svuid = ans->rgid = ans->svgid = 0;
    ans->prison = prison0;
    ans->cdir = ans->rdir = ans->jdir = rootvnode;

    return 0;
}

static int jbc_open_this(const struct jbc_cred* cred0, uintptr_t vnode)
{
    if (!vnode)
        return -1;

    struct jbc_cred cred = *cred0;

    jbc_jailbreak_cred(&cred);

    cred.cdir = cred.rdir = cred.jdir = vnode;

    jbc_set_cred_internal(&cred);

    int ans = open("/", 0);

    jbc_set_cred_internal(cred0);

    return ans;
}

static int swap64(uintptr_t p1, KmemKind k1, uintptr_t p2, KmemKind k2)
{
    uintptr_t v1 = jbc_krw_read64(p1, k1);
    uintptr_t v2 = jbc_krw_read64(p2, k2);

    if (ppcopyin(&v2, 1 + &v2, p1) || ppcopyin(&v1, 1 + &v1, p2))
        return -1;

    return 0;
}

static int return0(void)
{
    return 0;
}

static void* fake_vtable[16] = { 0 };

static int add_prison_ref(uintptr_t prison, int delta)
{
    uint32_t rc = 0;

    if (jbc_krw_memcpy((uintptr_t)&rc, prison + 0x14, sizeof(rc), KERNEL_HEAP) &&
        jbc_krw_memcpy((uintptr_t)&rc, prison + 0x14, sizeof(rc), KERNEL_TEXT))
        return -1;

    rc += delta;

    if (jbc_krw_memcpy(prison + 0x14, (uintptr_t)&rc, sizeof(rc), KERNEL_HEAP) &&
        jbc_krw_memcpy(prison + 0x14, (uintptr_t)&rc, sizeof(rc), KERNEL_TEXT))
        return -1;

    return 0;
}

int jbc_set_cred(const struct jbc_cred* newp)
{
    struct jbc_cred old, neww = *newp;

    if (jbc_get_cred(&old))
        return -1;

    if (old.cdir && !neww.cdir)
        neww.cdir = jbc_get_rootvnode();

    if (old.rdir && !neww.rdir)
        neww.rdir = jbc_get_rootvnode();

    if (old.jdir && !neww.jdir)
        neww.jdir = jbc_get_rootvnode();

    int cdir_fd = jbc_open_this(&old, neww.cdir);
    int rdir_fd = jbc_open_this(&old, neww.rdir);
    int jdir_fd = jbc_open_this(&old, neww.jdir);

    struct jbc_cred elevated = neww;

    elevated.cdir = old.cdir;
    elevated.jdir = old.jdir;
    elevated.rdir = old.rdir;

    if (elevated.prison && add_prison_ref(elevated.prison, 1))
        return -1;

    if (jbc_set_cred_internal(&elevated))
        return -1;

    if (old.prison && add_prison_ref(old.prison, -1))
        return -1;

    uintptr_t td = jbc_krw_get_td();
    uintptr_t proc = jbc_krw_read64(td + 8, KERNEL_HEAP);
    uintptr_t fd = jbc_krw_read64(proc + 0x48, KERNEL_HEAP);
    uintptr_t ofiles = jbc_krw_read64(fd, KERNEL_HEAP);

    int fds[3] = { cdir_fd, rdir_fd, jdir_fd };

    for (int i = 0; i < 3; i++)
    {
        if (fds[i] < 0)
            continue;

        uintptr_t file = jbc_krw_read64(ofiles + (uintptr_t)8 * (uintptr_t)fds[i], KERNEL_HEAP);

        if (swap64(file, KERNEL_HEAP, fd + 0x10 + (uintptr_t)8 * (uintptr_t)i, KERNEL_HEAP))
            return -1;

        if (jbc_krw_read64(file, KERNEL_HEAP) == 0)
        {
            if (!fake_vtable[0])
            {
                for (int j = 0; j < (int)(sizeof(fake_vtable) / sizeof(fake_vtable[0])); j++)
                    fake_vtable[j] = (void*)return0;
            }

            uintptr_t p = (uintptr_t)fake_vtable;

            if (ppcopyin(&p, 1 + &p, file + 8))
                return -1;
        }

        close(fds[i]);
    }

    return 0;
}

int jbc_jailbreak(struct jbc_jail_state* state)
{
    if (!state)
        return 1;

    if (jailbroken)
        return 0;

    jbc_get_cred(&state->original);

    state->root = state->original;

    jbc_jailbreak_cred(&state->root);
    jbc_set_cred(&state->root);

    jailbroken = 1;

    return 0;
}

int jbc_unjailbreak(struct jbc_jail_state* state)
{
    if (!state)
        return 1;

    if (!jailbroken)
        return 0;

    jbc_set_cred(&state->original);

    jailbroken = 0;

    return 0;
}

struct iovec
{
    const void* ptr;
    size_t size;
};

asm(
    ".text\n"
    "jbc_sys_unmount:\n"
    "mov $22, %rax\n"
    "mov %rcx, %r10\n"
    "syscall\n"
    "ret\n"

    "jbc_sys_mkdir:\n"
    "mov $136, %rax\n"
    "mov %rcx, %r10\n"
    "syscall\n"
    "ret\n"

    "jbc_sys_rmdir:\n"
    "mov $137, %rax\n"
    "mov %rcx, %r10\n"
    "syscall\n"
    "ret\n"

    "jbc_sys_getcwd:\n"
    "mov $326, %rax\n"
    "mov %rcx, %r10\n"
    "syscall\n"
    "ret\n"

    "jbc_sys_nmount:\n"
    "mov $378, %rax\n"
    "mov %rcx, %r10\n"
    "syscall\n"
    "ret\n"
);

int jbc_sys_unmount(const char* path, int flags);
int jbc_sys_mkdir(const char* path, int mode);
int jbc_sys_rmdir(const char* path);
int jbc_sys_getcwd(char* buf, size_t sz);
int jbc_sys_nmount(struct iovec* iov, unsigned int niov, int flags);

struct mount_in_sandbox_param
{
    const char* path;
    const char* name;
    int ans;
};

struct mount_asis_param
{
    const char* path;
    int ans;
};

void jbc_run_as_root(void (*fn)(void* arg), void* arg, int cwd_mode)
{
    struct jbc_cred cred;

    jbc_get_cred(&cred);

    struct jbc_cred root_cred = cred;

    jbc_jailbreak_cred(&root_cred);

    switch (cwd_mode)
    {
    case CWD_KEEP:
    default:
        root_cred.cdir = cred.cdir;
        break;

    case CWD_ROOT:
        root_cred.cdir = cred.rdir;
        break;

    case CWD_RESET:
        root_cred.cdir = root_cred.rdir;
        break;
    }

    jbc_set_cred(&root_cred);

    fn(arg);

    jbc_set_cred(&cred);
}

static void do_mount_in_sandbox(void* op)
{
    struct mount_in_sandbox_param* p = op;
    char path[JBC_MAX_PATH + 1] = { 0 };
    int error;
    size_t l1 = 0;
    size_t l2 = 0;
    size_t l3 = 0;

    if ((error = jbc_sys_getcwd(path, JBC_MAX_PATH)))
        goto err_out;

    while (path[l1])
        l1++;

    while (p->name[l2])
        l2++;

    if (l1 + l2 + 1 >= JBC_MAX_PATH)
        goto invalid;

    path[l1] = '/';

    {
        size_t part = 0;
        int dots = 1;

        for (size_t i = 0; i <= l2; i++)
        {
            const char c = p->name[i];

            if (c == '/' || c == 0)
            {
                if (part == 0 || (dots && part <= 2))
                    goto invalid;

                part = 0;
                dots = 1;
            }
            else
            {
                ++part;

                if (c != '.')
                    dots = 0;
            }

            path[l1 + 1 + i] = c;
        }
    }

    if (p->path)
    {
        for (size_t i = l1 + 1; i < l1 + 1 + l2; i++)
        {
            if (path[i] != '/')
                continue;

            path[i] = 0;
            error = jbc_sys_mkdir(path, 0777);
            path[i] = '/';

            if (error && error != EEXIST)
                goto err_out;
        }

        if ((error = jbc_sys_mkdir(path, 0777)))
            goto err_out;

        while (p->path[l3])
            l3++;

        struct iovec data[6] = {
            { "fstype", 7 },
            { "nullfs", 7 },
            { "fspath", 7 },
            { path, l1 + l2 + 2 },
            { "target", 7 },
            { p->path, l3 + 1 },
        };

        if ((error = jbc_sys_nmount(data, 6, 0)))
        {
            jbc_sys_rmdir(path);
            goto err_out;
        }
    }
    else
    {
        if ((error = jbc_sys_unmount(path, 0)))
            goto err_out;

        if ((error = jbc_sys_rmdir(path)))
            goto err_out;
    }

    return;

invalid:
    error = EINVAL;

err_out:
    p->ans = error;
}

int jbc_mount_in_sandbox(const char* system_path, const char* mnt_name)
{
    struct mount_in_sandbox_param op = {
        .path = system_path,
        .name = mnt_name,
        .ans = 0,
    };

    jbc_run_as_root(do_mount_in_sandbox, &op, CWD_ROOT);

    return op.ans;
}

static void do_mount_asis_in_sandbox(void* op)
{
    struct mount_asis_param* p = op;
    char path[JBC_MAX_PATH + 1] = { 0 };
    size_t len = 0;
    int error;

    while (p->path[len] && len < JBC_MAX_PATH)
    {
        path[len] = p->path[len];
        len++;
    }

    path[len] = 0;

    for (size_t i = 1; i < len; i++)
    {
        if (path[i] != '/')
            continue;

        path[i] = 0;
        jbc_sys_mkdir(path, 0777);
        path[i] = '/';
    }

    if ((error = jbc_sys_mkdir(path, 0777)) && error != EEXIST)
        goto err_out;

    struct iovec data[6] = {
        { "fstype", 7 },
        { "nullfs", 7 },
        { "fspath", 7 },
        { path, len + 1 },
        { "target", 7 },
        { p->path, len + 1 },
    };

    if ((error = jbc_sys_nmount(data, 6, 0)))
    {
        jbc_sys_rmdir(path);
        goto err_out;
    }

    return;

err_out:
    p->ans = error;
}

int jbc_mount_asis_in_sandbox(const char* system_path)
{
    struct mount_asis_param op = {
        .path = system_path,
        .ans = 0,
    };

    jbc_run_as_root(do_mount_asis_in_sandbox, &op, CWD_ROOT);

    return op.ans;
}

static void do_unmount_in_sandbox(void* op)
{
    struct mount_asis_param* p = op;
    char path[JBC_MAX_PATH + 1] = { 0 };
    int error;

    if (p->path[0] == '/')
    {
        size_t len = 0;

        while (p->path[len] && len < JBC_MAX_PATH)
        {
            path[len] = p->path[len];
            len++;
        }

        path[len] = 0;
    }
    else
    {
        size_t l1 = 0;
        size_t l2 = 0;

        if ((error = jbc_sys_getcwd(path, JBC_MAX_PATH)))
            goto err_out;

        while (path[l1])
            l1++;

        while (p->path[l2])
            l2++;

        if (l1 + l2 + 1 >= JBC_MAX_PATH)
        {
            error = EINVAL;
            goto err_out;
        }

        path[l1] = '/';

        for (size_t i = 0; i <= l2; i++)
            path[l1 + 1 + i] = p->path[i];
    }

    if ((error = jbc_sys_unmount(path, 0)))
        goto err_out;

    if ((error = jbc_sys_rmdir(path)))
        goto err_out;

    return;

err_out:
    p->ans = error;
}

int jbc_unmount_in_sandbox(const char* path)
{
    struct mount_asis_param op = {
        .path = path,
        .ans = 0,
    };

    jbc_run_as_root(do_unmount_in_sandbox, &op, CWD_ROOT);

    return op.ans;
}
