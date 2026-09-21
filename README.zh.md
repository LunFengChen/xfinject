# xfinject

[English](README.md)

Android ARM64 zygote 注入器。在 `setArgV0` 写 4 字节 `B`，跳进
`libandroid_runtime` 里一块闲函数（优先 `AndroidRuntime::startVm*`），在匹配的
子进程里 `dlopen` payload。没有 live-pid ptrace 路径。

Fork 自 [Arsylk/gozinject](https://github.com/Arsylk/gozinject)。spawn 路径的改动在
这棵树里；kit 侧选 backend 不放进 xfinject。

```bash
# Spawn：等主进程。
./xfinjectd -pkg com.example.app -lib /path/libpayload.so

# Spawn：等指定子进程。
./xfinjectd -pkg com.example.app -process-name com.example.app:remote -lib /path/libpayload.so
```

`-process-name` 是 zygote 路径的 argv0 过滤器：默认等主进程，拒绝 `pkg:xxx`
以及 `com.google.euiccpixel` 这类 shared-UID 名字。只有 argv0 还没定下来时，
才用 UID 兜底。

---

## 威胁模型

扫描器跑在**目标 app 的 UID sandbox 里**。它能：

- 读自己的 `/proc/self/maps`、`/proc/self/smaps`、`/proc/self/status`
- 用 `dl_iterate_phdr` / `dlinfo` 走 linker 的 `solist`
- 把内存区域跟系统库磁盘副本做 hash
- 枚举 `/proc/self/fd`
- 看 app 数据目录里的文件
- 读线程名、信号掩码、cwd、环境变量

它读不了别的进程的 `/proc/<pid>/*`（SELinux + UID 隔离），也读不了内核 ring buffer。
注入器和可选的 `xfqtrace-hide` KPM 在这个 sandbox 外面。

---

## 总流程

```
host                                         device (rooted)
────                                         ──────────────
./build-xfinject.sh ──push──> /data/local/tmp/xfinjectd
                    ──push──> /data/local/tmp/<lib>.so

                              ┌─────────────────────────────────────────────┐
                              │  injector (root)                            │
                              │                                             │
                              │  1. 从 build.prop 读 API                    │
                              │  2. 解析 app UID                            │
                              │  3. 清掉上次留下的 xfqtrace-hide 条目       │
                              │  4. force-stop pkg，等到进程消失            │
                              │  5. 把 payload 拷到 files/.org.chromium.*   │
                              │  6. 解析 setArgV0 + startVm + dlopen        │
                              │  7. 写 cave（stub@0 + stage@0x100）         │
                              │     再在 setArgV0 写 4 字节 B               │
                              │  8. am start <main_activity>                │
                              │  9. 在新的 zygote 子进程里扫 mailbox ────┐  │
                              │ 10. 还原子进程的 setArgV0                │  │
                              │ 11. gate=1 → 真正的 setArgV0             │  │
                              │ 12. 按 argv0+uid 接受，否则拒绝          │  ┌┴──────────────────┐
                              │ 13. 按个 gate 每个 payload 的 dlopen     ├──┤ child             │
                              │ 14. 延迟 soinfo unlink + 藏 VMA          │  │  mmap RW mailbox  │
                              │ 15. 藏 mailbox VMA，还原 cave            │  │  BR 进 cave stage │
                              │ 16. 退出                                 │  │  status=1 ready   │
                              └──────────────────────────────────────────┘  │  BLR 真 setArgV0  │
                                                                            │  dlopen / unlink  │
                                                                            │  madvise CoW      │
                                                                            │  status=3 RET     │
                                                                            └───────────────────┘
```

图里是单 payload 的主干。多个 `-lib` 时 stage 按顺序加载，injector 逐个放行。
zygote 上的 hook 是一次性字节补丁，子进程 mailbox 一出现就还原。zygote 自己在
injector 退出时还原。

```
setArgV0          startVm cave
┌────────┐        ┌──────────────────────────────┐
│ 4-byte │──B───▶ │ 140-byte stub @0             │
│   B    │        │ 4KiB stage     @0x100        │
└────────┘        └──────────────────────────────┘
```

---

## 为什么是这个形状

### 1. Trap 位置：`setArgV0`

hook 的是 `/system/lib64/libandroid_runtime.so` 里的
`_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring`。Java 框架对每个
fork 出来的 app **恰好调一次**——在 `fork()` **之后**、app 主代码跑起来 **之前**——
把进程名从 `<pre-initialized>` 改成包名。这时反篡改还没武装，进程已经是 zygote
的孩子。

别的入口不行：

- zygote 生命周期里的函数会对每次 fork 开火，包括 zygote 自己。
- linker 太早（没有 JNI，也没有进程身份）。
- app 库的 `JNI_OnLoad` 太晚。

`setArgV0` 只需要放下 4 字节 `B`。Android 10 上这个符号 256 字节，够跳转，塞不下
368 字节的 inline stub——所以 stub 和 stage 放进 cave，优先 `AndroidRuntime::startVm*`。
zygote 打补丁前已经跑过 `startVm`，spawn 期间这块函数体是闲的。

### 2. Stub + stage，不是 inline trap

短 stub（`asm/cave_stub.s`）放在 cave 偏移 0。它只做三件事：

1. `getpid()` 对上 zygote → 落到真正的 `setArgV0`。不相干的 fork 同样先走过去，
   等 host 在改名之后拒绝。
2. 具体子进程分配 4 KB 匿名 RW mailbox。
3. `BR` 到已经写在 cave `+0x100` 的 stage，`x16 = mailbox`。

stub 只用 `x16`/`x17`（IP scratch）和几个 caller-saved 临时寄存器，不用
callee-saved。更早一版拿 `x21`/`x22` 当 scratch，会悄悄弄坏 ART；app 当时还能跑，
过一会儿才崩。

4 KB stage（`asm/stage_dlopen.s`）从 cave 跑，**绝不从 `setArgV0` 那页跑**。这是
icache 约束：injector 还原子进程 hook 时，不能把还在执行的 shellcode 覆盖掉。
inline trap 再 `madvise` 自己那页是不安全的。

`asm/cave_stub.s` 把 embed 垫到 368 字节。那是 `.bin` 对齐，不是第二条 trap。

### 3. Mailbox 握手

mailbox 是 stub 建出来的 RW 映射里一块 56 字节结构：

| 偏移 | 名字   | 谁写       | 含义 |
|------|--------|------------|------|
| `0x00` | handle | stage      | 当前正在加载的 payload 的 dlopen 返回值 |
| `0x08` | pid    | stage      | 子进程 `getpid` |
| `0x10` | status | stage      | `1` 已报到，`2` 真 `setArgV0` 之后，`3` 结束 |
| `0x18` | gate   | injector   | `1` 放行 `setArgV0`；`2` 接受 / `0` 拒绝；`i+3` 确认 payload `i` |
| `0x20` | loaded | stage      | payload `i` 的 dlopen 返回后写成 `i+1` |
| `0x28` | stage  | stub       | cave 里 stage 的地址，给 injector 还原用 |
| `0x30` | magic  | stage      | mailbox 身份 |

顺序：

1. stage 写 `pid` + `status=1`，自旋直到 `gate >= 1`。
2. injector 还原子进程的 `setArgV0` 页，写 `gate=1`。
3. stage `BLR` 真正的 `setArgV0` **一次**（原字节已经回去了），然后 `status=2`。
4. host 按 argv0 + UID 分类。接受 → `gate=2`。拒绝 → `gate=0`，继续等下一次 fork。
   zygote 上的 trap 一直留着，直到有一个被接受的孩子把 payload 装上。
5. 对每个 payload `i`：`__loader_dlopen(path[i], RTLD_NOW, NULL)`，`unlinkat`
   暂存副本，`loaded=i+1`，自旋直到 `gate >= i+3`。
6. `madvise` 把 CoW 过的 `setArgV0` 页丢回 file-backed，`status=3`，`RET`。

handle 槽在发布和确认之间保持稳定，因为 stage 会卡在 ack 上，确认前不会覆盖。
soinfo unlink 等到所有 payload 都加载完才做（再稍微晚一点，让 linker 先把 app
自己的 SO 拉起来）。如果此时 unlink 的还是 solist 尾巴，linker 的 tail 指针会悬空，
下一个 payload 的节点就从链表头走丢。

### 4. 把 CoW 页还原成和磁盘一致

往 zygote 的 `setArgV0` 写 trap 会触发 Copy-on-Write：内核做一页匿名私有页，拷
file-backed 字节，再打补丁。把原字节写回去只是**内容还原**，页本身还是匿名的，
不是 file-backed。

- **zygote 里**：`/proc/zygote/smaps` 有 SELinux。app 读不到。trap/还原之后
  zygote 可能留下 8 KB 匿名 CoW，这个接受。
- **子进程里**：stage `madvise(..., MADV_DONTNEED)` 丢掉匿名页；之后再访问会从
  page cache fault 回来。smaps 的 `Anonymous` / `Private_Dirty` 归零，那 4 字节
  窗口和磁盘 hash 一致。

如果没有 `process_madvise` / `pidfd_open`（Android 10），injector 只在原地写回
字节，靠子进程自己的 `madvise`。

### 5. soinfo unlink

`dlopen` 之后 payload 挂在 `__dl__ZL6solist` 上。`dl_iterate_phdr` 会看见它。
injector 顺着 `next` 走，用暂存路径和 bionic soinfo 里记下的 dlopen handle 匹配，
然后改前一个节点的 `next`（或者改头指针）。

walker 会在一小段 `realpath` 偏移窗口里试，只接受以 `/` 开头的解码，这样不同
API 的 AOSP 结构漂移能吃下来。

### 6. 藏 `/proc/maps`

可选 `xfqtrace-hide` KPM。`-vma-hide` 是 `auto`（装了就用）、`always`、`never`。
JSON 的 `hide.mode` 映射到同一组开关（`kpm`/`always`，`none`/`never`）。顶层
`vma_hide` 优先。

启用时，列出的 VMA 从 `/proc/<pid>/maps` 和 `smaps` 消失，**只对 UID 对得上的
读者**。root 永远绕过。页还在映射着。

会藏的范围：

- payload 的 3 个 PT_LOAD（`r-xp`、`r--p`、`rw-p`）
- 碰到 payload 边界的 Bionic guard 页（`---p`）
- 最后一个 payload 段后面的 `[anon:.bss]`
- 那 4 KB 匿名 RW mailbox

stage 自己住在还原后的 `startVm` cave 里，没有额外的 RX 映射要藏。卫星 VMA
发现是不动点：每加一块就扩展边界，所以
`r-xp ↔ ---p ↔ r--p ↔ ---p ↔ rw-p ↔ [anon:.bss]` 一轮就能收干净。

上次注入留下的 per-UID 条目在 `spawn.Run` 开头清掉，即使这次是
`-vma-hide=never`。KPM 状态比 injector 进程活得久。

### 7. 文件系统

暂存 payload 在 `/data/user/0/<pkg>/files/.org.chromium.<rand>.tmp`。`dlopen`
之后，**stage** 在子进程里 `unlinkat`，这个 syscall 看起来像 app 自己删文件。
inode 靠已经 mmap 的段活着。用户的 `-lib` 源文件 stage 不会去打开。

### 8. 注入器二进制

`./build-xfinject.sh` / `xmake b injector` 用 `-trimpath -ldflags="-s -w"`。
`xmake run` 推到 `/data/local/tmp/app_process_XXXX`，跑完删掉。

---

## 目录

```
cmd/xfinjectd/            CLI
cmd/libxfinject/          c-shared 包装
api.go, service.go        公开包 xfinject
internal/spawn            zygote trap、等 child、cloak
internal/hide             soinfo unlink + KPM maps hide
internal/shellcode        cave stub / dlopen stage embed
internal/{logx,procfs,mem,elfx,android,kpm}
asm/cave_stub.s           cave stub → internal/shellcode/cave_stub.bin
asm/stage_dlopen.s        4 KB stage → internal/shellcode/stage_dlopen.bin
```

cave 布局：stub 在偏移 0，stage 在 `+0x100`，一共 `CAVE_SIZE = 4352`。
`xmake b injector` 会重汇编每个 `.s`，跟提交的 `.bin` 对不上就失败。改过源文件
之后：

```bash
xmake stubgen            # 需要 aarch64-linux-gnu-as / objcopy
```

label 挪了的话，同步改 `internal/shellcode/builder.go` 里的偏移常量。

---

## 构建

```bash
./build-xfinject.sh          # dist/xfinjectd, dist/libxfinject.so
go test ./... -count=1
xmake b injector             # dist/injector（同一套 CLI，android/arm64）
```

需要 root 设备（`su` / `sx`）。`xfqtrace-hide.kpm` 可选；没有它，soinfo unlink
和磁盘清理照样跑。root 必须能写 zygote 的 `/proc/<pid>/mem`。

## 用法

```bash
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -lib /path/to/libbar.so
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -debug
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -logcat
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -logtag MyTag
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so -vma-hide=never

# 持久日志写到 app 私有目录。
./xfinjectd -pkg com.example.app -lib /path/to/libfoo.so \
  -log-file /data/user/0/com.example.app/files/xfinject.log

# dlopen 之后可选调一个符号。
./xfinjectd -pkg com.example.app -lib /path/to/libxfqtrace.so \
  -autostart-symbol xfqtrace_configure_file_and_start_async \
  -autostart-arg /data/data/com.example.app/files/xfqtrace_config.json
```

| 参数 | 含义 |
|------|------|
| `-lib` | payload 路径，可重复，顺序保留。`/src:dest` 固定暂存文件名 |
| `-app-file` | 启动前拷一份伴随文件进 `files/` |
| `-vma-hide` | `auto`（默认）/ `always` / `never` |
| `-log-file` | 追加纯文本日志；终端输出还在 |
| `-logcat` / `-logtag` | dlopen 之后跟子进程 logcat |

JSON 请求（`-request`）吃同一组字段，外加 `process_name` / `vma_hide`。
见 `examples/request.json`。

`xmake run --pkg=... --lib=a.so,b.so` 会推 injector 和 payload，用 `su` 跑，然后
删掉设备上的副本。

### 样例输出（info）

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

日志两头是 `xfinject start` 和 `cloaked` / `loaded`。每次等待都是对 mailbox 或
`/proc` 状态的有界轮询。

---

## 藏不住的东西

- **zygote 的 `libandroid_runtime.so` `.text`** 在 trap/还原之后可能留下 8 KB
  匿名 CoW。app UID 读不到 zygote 的 maps。
- **payload 自己的行为**（hook、文件、网络）。那是 payload 的卫生问题。
- **page cache 热痕迹**：暂存 `.tmp` 在 `unlinkat` 之前在磁盘上存在过。sandbox
  里的 app 观察不到。
- **没有 `xfqtrace-hide` 时**，soinfo unlink 仍会跑，但 payload VMA 还在
  `/proc/self/maps` 里。

root 读会按设计绕过 hide。要确认 app 真看不见，得用同 UID 的 helper 去看。

---

## License

[MIT](LICENSE) © 2026 Arsylk，本 fork 含 spawn 路径改动。
