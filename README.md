# xfinject

[中文](README.zh.md)

Android ARM64 zygote injector. It patches `setArgV0` with a 4-byte `B`
into an unused `libandroid_runtime` function (preferably `AndroidRuntime::startVm*`)
and `dlopen`s payloads in the matching child. There is no live-pid ptrace path.

Fork of [Arsylk/gozinject](https://github.com/Arsylk/gozinject). Spawn-path work lives
here; kit-side backend selection stays outside this tree.

```bash
# Spawn: wait for the main process.
./xfinjectd -pkg com.example.app -lib /path/libpayload.so

# Spawn: wait for a named subprocess.
./xfinjectd -pkg com.example.app -process-name com.example.app:remote -lib /path/libpayload.so
```

`-process-name` is the zygote-path argv0 filter: default waits for the main process
and rejects `pkg:xxx` plus shared-UID names such as `com.google.euiccpixel`.
UID fallback only runs when argv0 is still unsettled.

---

## Threat model

The scanner runs **inside the target app's UID sandbox**. It can:

- Read its own `/proc/self/maps`, `/proc/self/smaps`, `/proc/self/status`
- Walk the linker's `solist` via `dl_iterate_phdr` / `dlinfo`
- Hash memory regions against on-disk copies of system libraries
- Enumerate `/proc/self/fd`
- Inspect files inside the app data dir
- Read thread names, signal masks, cwd, environment

It cannot read other processes' `/proc/<pid>/*` (SELinux + UID isolation), and it
cannot read kernel ring buffers. The injector plus optional `xfqtrace-hide` KPM
run outside that sandbox.

---

## High-level flow

```
host                                         device (rooted)
────                                         ──────────────
./build-xfinject.sh ──push──> /data/local/tmp/xfinjectd
                    ──push──> /data/local/tmp/<lib>.so

                              ┌─────────────────────────────────────────────┐
                              │  injector (root)                            │
                              │                                             │
                              │  1. detect API from build.prop              │
                              │  2. resolve app UID                         │
                              │  3. clear stale xfqtrace-hide entries       │
                              │  4. force-stop pkg, wait until gone         │
                              │  5. stage payload → files/.org.chromium.*   │
                              │  6. resolve setArgV0 + startVm + dlopen     │
                              │  7. write cave (stub@0 + stage@0x100)       │
                              │     + 4-byte B at setArgV0                  │
                              │  8. am start <main_activity>                │
                              │  9. poll mailbox in new zygote children ─┐  │
                              │ 10. restore child's setArgV0             │  │
                              │ 11. gate=1 → real setArgV0               │  │
                              │ 12. accept by argv0+uid, or reject       │  ┌┴──────────────────┐
                              │ 13. gate each payload dlopen             ├──┤ child             │
                              │ 14. delayed soinfo unlink + VMA hide     │  │  mmap RW mailbox  │
                              │ 15. hide mailbox VMA, restore cave       │  │  BR to cave stage │
                              │ 16. exit                                 │  │  status=1 ready   │
                              └──────────────────────────────────────────┘  │  BLR real setArgV0│
                                                                            │  dlopen / unlink  │
                                                                            │  madvise CoW      │
                                                                            │  status=3 RET     │
                                                                            └───────────────────┘
```

The diagram is the single-payload essence. With several `-lib` payloads the stage
loads them in order and the injector gates each one. The zygote hook is a one-shot
byte patch, restored in the child as soon as the mailbox appears. Zygote itself is
restored when the injector exits.

```
setArgV0          startVm cave
┌────────┐        ┌──────────────────────────────┐
│ 4-byte │──B───▶ │ 140-byte stub @0             │
│   B    │        │ 4KiB stage     @0x100        │
└────────┘        └──────────────────────────────┘
```

---

## Why this shape

### 1. Trap location: `setArgV0`

We trap `_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring` in
`/system/lib64/libandroid_runtime.so`. The Java framework calls this exactly once
per forked app — **after** `fork()` and **before** the app's main code runs — to
rename the process from `<pre-initialized>` to its package name. That is the
window where anti-tamper is not yet armed, but the process is already a zygote
child.

Why not other entry points:

- A zygote-lifetime function would fire for every fork, including zygote itself.
- The linker is too early (no JNI, no process identity).
- `JNI_OnLoad` of an app library is too late.

`setArgV0` only needs to hold a 4-byte `B`. On Android 10 the symbol is 256 bytes,
which is plenty for the branch and too small for a 368-byte inline stub — that is
why the stub and stage live in a cave, preferably `AndroidRuntime::startVm*`.
Zygote has already run `startVm` before we patch, so the body is idle during spawn.

### 2. Stub + stage, not an inline trap

The compact stub (`asm/cave_stub.s`) lives at cave offset 0. Its job:

1. `getpid()` matches zygote → fall through to the real `setArgV0`. Unrelated
   forks do the same until the host rejects them after rename.
2. Concrete children allocate a 4 KB anonymous RW mailbox.
3. `BR` to the stage already written at cave `+0x100`, with `x16 = mailbox`.

The stub uses `x16`/`x17` (IP scratch) and a few caller-saved temps — never
callee-saved registers. An earlier revision used `x21`/`x22` as scratch and
silently corrupted ART; the app kept running and crashed later.

The 4 KB stage (`asm/stage_dlopen.s`) runs from the cave, **never from the `setArgV0`
page**. That is the icache rule: the injector can restore the child's hook without
clobbering still-executing shellcode. An inline trap that then `madvise`s its own
page is unsafe.

`asm/cave_stub.s` pads the embed to 368 bytes. That pad is alignment for the
`.bin`, not a second trap.

### 3. Mailbox handshake

The mailbox is a 56-byte struct in the stub-created RW mapping:

| offset | name   | written by | meaning |
|--------|--------|------------|---------|
| `0x00` | handle | stage      | dlopen return for the payload currently loading |
| `0x08` | pid    | stage      | child's `getpid` |
| `0x10` | status | stage      | `1` announced, `2` after real `setArgV0`, `3` done |
| `0x18` | gate   | injector   | `1` releases `setArgV0`; `2` accept / `0` reject; `i+3` acks payload `i` |
| `0x20` | loaded | stage      | `i+1` once payload `i`'s dlopen has returned |
| `0x28` | stage  | stub       | cave stage address, so the injector can restore it |
| `0x30` | magic  | stage      | mailbox identity |

Sequence:

1. Stage writes `pid` + `status=1`, spins until `gate >= 1`.
2. Injector restores the child's `setArgV0` page, writes `gate=1`.
3. Stage `BLR`s the real `setArgV0` **once** (original bytes are back), then
   `status=2`.
4. Host classifies the child by argv0 + UID. Accept → `gate=2`. Reject → `gate=0`
   and keep waiting for the next fork. Zygote stays trapped until an accepted
   child loads the payload.
5. For each payload `i`: `__loader_dlopen(path[i], RTLD_NOW, NULL)`, `unlinkat`
   the staged copy, `loaded=i+1`, spin until `gate >= i+3`.
6. `madvise` the CoW'd `setArgV0` pages back to file-backed, `status=3`, `RET`.

The handle slot stays stable between publish and ack because the stage blocks
on the ack before overwriting it. soinfo unlink is deferred until after every
payload is loaded (and delayed a bit further so the linker has finished bringing
up the app's own SOs). Unlinking a soinfo that is still the solist tail would
dangle the linker's tail pointer and orphan the next payload.

### 4. CoW restoration to byte-identity

Writing the trap to zygote's `setArgV0` triggers Copy-on-Write: the kernel makes
an anonymous private page, copies the file-backed bytes, applies the trap.
Writing the original bytes back **content-restores** but does **not** make the
page file-backed again.

- **In zygote**: `/proc/zygote/smaps` is SELinux-gated. Apps cannot read it.
  Zygote may keep an 8 KB anonymous CoW after the trap/restore cycle; that is
  accepted.
- **In the child**: the stage `madvise(..., MADV_DONTNEED)` drops the anonymous
  page; later access faults back from the page cache. smaps `Anonymous` /
  `Private_Dirty` go back to zero, and the 4-byte window hashes to disk.

If `process_madvise` / `pidfd_open` is missing (Android 10), the injector restores
bytes in place and relies on that child `madvise`.

### 5. soinfo unlink

After `dlopen`, the payload sits on `__dl__ZL6solist`. `dl_iterate_phdr` would
see it. The injector walks `next`, matches the staged path and the dlopen handle
stored in bionic's soinfo, then patches the previous node's `next` (or the head).

The walker probes a small window of `realpath` offsets and accepts only
`/`-prefixed decodes, so AOSP struct drift across API levels is absorbed.

### 6. `/proc/maps` hiding

Optional `xfqtrace-hide` KPM. `-vma-hide` is `auto` (use it iff loaded), `always`,
or `never`. JSON `hide.mode` maps onto the same switch (`kpm`/`always`,
`none`/`never`). Top-level `vma_hide` wins.

When active, listed VMAs disappear from `/proc/<pid>/maps` and `smaps` **only for
readers whose UID matches**. Root always bypasses. Pages stay mapped.

Hidden ranges:

- 3 payload PT_LOAD segments (`r-xp`, `r--p`, `rw-p`)
- Bionic guard pages (`---p`) touching a payload boundary
- `[anon:.bss]` after the last payload segment
- the 4 KB anonymous RW mailbox

The stage itself lives in the restored `startVm` cave, so there is no extra RX
mapping to hide. Satellite discovery is fixed-point: each new region extends the
boundary set, so `r-xp ↔ ---p ↔ r--p ↔ ---p ↔ rw-p ↔ [anon:.bss]` is absorbed in
one pass.

Stale per-UID entries from a previous run are cleared at the start of
`spawn.Run`, even when this run is `-vma-hide=never`. KPM state outlives the
injector process.

### 7. Filesystem

The staged payload is `/data/user/0/<pkg>/files/.org.chromium.<rand>.tmp`. After
`dlopen`, the **stage** `unlinkat`s from inside the child, so the syscall looks
like app file activity. The inode stays alive through the mapped segments. The
user's `-lib` source is never opened by the stage.

### 8. Injector binary

`./build-xfinject.sh` / `xmake b injector` use `-trimpath -ldflags="-s -w"`.
`xmake run` pushes to `/data/local/tmp/app_process_XXXX` and deletes it after
the run.

---

## Layout

```
cmd/xfinjectd/            CLI
cmd/libxfinject/          c-shared wrapper
api.go, service.go        public package xfinject
internal/spawn            zygote trap, child wait, cloak
internal/hide             soinfo unlink + KPM maps hide
internal/shellcode        cave stub / dlopen stage embed
internal/{logx,procfs,mem,elfx,android,kpm}
asm/cave_stub.s           cave stub → internal/shellcode/cave_stub.bin
asm/stage_dlopen.s        4 KB stage → internal/shellcode/stage_dlopen.bin
```

Cave packing: stub at offset 0, stage at `+0x100`, total `CAVE_SIZE = 4352`.
`xmake b injector` reassembles each `.s` and fails if it no longer matches the
committed `.bin`. After editing a source:

```bash
xmake stubgen            # needs aarch64-linux-gnu-as / objcopy
```

If a label moved, also update the offset constants in `internal/shellcode/builder.go`.

---

## Build

```bash
./build-xfinject.sh          # dist/xfinjectd, dist/libxfinject.so
go test ./... -count=1
xmake b injector             # dist/injector (same CLI, android/arm64)
```

Needs a rooted device (`su` / `sx`). `xfqtrace-hide.kpm` is optional; without it,
soinfo unlink and on-disk cleanup still run. Root must be able to write
`/proc/<pid>/mem` for zygote.

## Usage

```bash
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -lib /path/to/libbar.so
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -debug
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -logcat
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -logtag MyTag
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -vma-hide=never

# Durable log in the app private dir.
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so \
  -log-file /data/user/0/com.example.app/files/xfinject.log

# Optional post-dlopen call.
./xfinjectd -pkg com.example.app -lib /path/to/libxfqtrace.so \
  -autostart-symbol xfqtrace_configure_file_and_start_async \
  -autostart-arg /data/data/com.example.app/files/xfqtrace_config.json
```

| flag | meaning |
|------|---------|
| `-lib` | payload path, repeatable, load order preserved. `/src:dest` keeps a stable staged name |
| `-app-file` | copy a companion file into `files/` before launch |
| `-vma-hide` | `auto` (default) / `always` / `never` |
| `-log-file` | append plain logs; terminal output stays |
| `-logcat` / `-logtag` | stream the child's logcat after dlopen |

JSON request (`-request`) accepts the same fields plus `process_name` /
`vma_hide`. See `examples/request.json`.

`xmake run --pkg=... --lib=a.so,b.so` pushes injector + payloads, runs under
`su`, then removes the device copies.

### Sample output (info)

```
[+] xfinject start package=com.example.app payloads=2
[+] vma_hide mode=auto active=true
[+] zygote located zygote_pid=1012
[+] install trap addr=0x7f0b804f18 size=4 cave=...startVm... cave_size=4352
[+] waiting for stage package=com.example.app zygote_pid=1012 timeout_ms=20000
[+] stage ready child_pid=23761 mailbox=0x7f1840d140 value=0x1
[+] stage child accepted child_pid=23761 argv0=com.example.app reason=name-and-uid
[+] dlopen complete index=0 payload=/data/user/0/com.example.app/files/.org.chromium....tmp
[+] cloaked child_pid=23761 payloads=2 uid=10511 elapsed_ms=249
```

The trace bookends with `xfinject start` and `cloaked` / `loaded`. Every wait is a
bounded poll on an observable mailbox or `/proc` transition.

---

## What this does not hide

- **Zygote's `libandroid_runtime.so` `.text`** may keep 8 KB anonymous CoW after
  the trap/restore cycle. App UIDs cannot read zygote maps.
- **Payload behaviour** (hooks, files, network). That is payload hygiene.
- **Page-cache thermal**: the staged `.tmp` existed on disk before `unlinkat`.
  Not observable from a sandboxed app.
- **Without `xfqtrace-hide`**, soinfo unlink still runs but payload VMAs stay in
  `/proc/self/maps`.

Root reads bypass the hide filter by design. To confirm the app is blind, inspect
from a same-UID helper.

---

## License

[MIT](LICENSE) © 2026 Arsylk, with spawn-path changes in this fork.
