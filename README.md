# libjbc

A firmware-agnostic sandbox escape for PS4 and PS5 homebrew, as used by [CoD-x](https://github.com/ItsJokerZz/CoD-x).

It walks the process list up to PID 1 (init), copies its prison and root vnode into the calling process, and keeps the prison reference counts and directory vnodes balanced so the process can switch back cleanly.

## API

| Function | What it does |
| --- | --- |
| `jbc_jailbreak(state)` / `jbc_unjailbreak(state)` | Escapes the sandbox and later puts the original credentials back |
| `jbc_run_as_root(fn, arg, cwd_mode)` | Runs `fn` with root credentials, then restores the old ones |
| `jbc_mount_in_sandbox(system_path, name)` | Null-mounts `system_path` at `name` inside the sandbox; `name` may be a nested path and missing parent folders are created |
| `jbc_mount_asis_in_sandbox(system_path)` | Null-mounts `system_path` at the same path inside the sandbox; from C++ this is also `jbc_mount_in_sandbox(system_path)` |
| `jbc_unmount_in_sandbox(path)` | Unmounts and removes a mount, given its sandbox name or an absolute path |
| `jbc_get_cred` / `jbc_set_cred` / `jbc_jailbreak_cred` | Reads, writes or builds credentials by hand |
| `jbc_krw_*` | Kernel read, write and call helpers |

Mount functions return 0 or an errno value.

## Building

Needs the [OpenOrbis toolchain](https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain) with `OO_PS4_TOOLCHAIN` set.

```sh
make
make install
```

`make install` copies `libjbc.h` and `libjbc.a` into the toolchain.

## Credits

Based on [sleirsgoevy/ps4-libjbc](https://github.com/sleirsgoevy/ps4-libjbc), with changes from [bucanero](https://github.com/bucanero/ps4-libjbc).
