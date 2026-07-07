// Tiny setArgV0 stub: RW mailbox + executable stage mapping.
//
// Zygote itself must behave like the real process.  Every concrete child that
// reaches setArgV0 gets a mailbox and pauses in stage_dlopen; the host restores
// this child's trap page, lets the real setArgV0 run, then accepts/rejects by
// the real post-setArgV0 cmdline/uid.  This avoids relying on getuid() inside
// the stub, because some apps call setArgV0 before dropping from root.
.text
.global _start
_start:
    sub  sp, sp, #80
    stp  x0, x1, [sp]
    stp  x2, x3, [sp, #16]

    mov  x8, #172              // getpid
    svc  #0
    .word 0x52800001           // patch: movz w1, zygotePid
    cmp  w0, w1
    b.eq _orig

    // Concrete app child: mailbox = mmap(NULL, 4096, RW,
    // MAP_PRIVATE|MAP_ANON, -1, 0).  stage_dlopen will publish pid/status.
    mov  x0, #0
    mov  x1, #4096
    mov  x2, #3
    mov  x3, #0x22
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222
    svc  #0
    cmp  x0, #0
    b.lt _orig
    str  x0, [sp, #56]         // mailbox; do not trust scratch regs across SVC

    // fd = openat(AT_FDCWD, stage_path, O_RDONLY, 0)
    adr  x0, _stage_path
    mov  x1, x0
    mov  x0, #-100
    mov  x2, #0
    mov  x8, #56
    svc  #0
    cmp  x0, #0
    b.lt _orig
    str  x0, [sp, #64]         // stage fd

_stage_mode_branch:
    nop                         // patched to "b _file_backed" for file-first mode

    // Prefer anonymous RW + read + mprotect(RX): some apps/devices reject a
    // single RWX mmap during early specialization, but accept the normal JIT-like
    // two-step RW -> RX transition.  If that still fails, fall back to a normal
    // file-backed RX mapping.  The host may patch _stage_mode_branch to skip
    // directly to _file_backed for the retry path.
    mov  x0, #0
    mov  x1, #4096
    mov  x2, #3
    mov  x3, #0x22
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222
    svc  #0
    cmp  x0, #0
    b.lt _file_backed
    str  x0, [sp, #72]         // stage code
    ldr  x0, [sp, #64]
    ldr  x1, [sp, #72]
    mov  x2, #4096
    mov  x8, #63
    svc  #0
    cmp  x0, #0
    b.le _file_backed
    ldr  x0, [sp, #72]
    mov  x1, #4096
    mov  x2, #5
    mov  x8, #226
    svc  #0
    cmp  x0, #0
    b.eq _stage_ready

_file_backed:
    mov  x0, #0
    mov  x1, #4096
    mov  x2, #5
    mov  x3, #2
    ldr  x4, [sp, #64]
    mov  x5, #0
    mov  x8, #222
    svc  #0
    cmp  x0, #0
    b.lt _close_ret
    str  x0, [sp, #72]         // stage code

_stage_ready:
    ldr  x16, [sp, #56]
    ldr  x17, [sp, #72]
    str  x17, [x16, #40]       // RX stage base for optional host-side hiding
    ldp  x2, x3, [sp, #16]
    ldp  x0, x1, [sp]
    add  sp, sp, #80
    br   x17

_close_ret:
    // On failure we fall back to the real setArgV0.  Avoid extra syscalls in
    // this tiny trap body; the child will either continue normally or die soon.
    // The successful path intentionally leaves the stage fd open as well so the
    // whole generic dual-mapping stub still fits inside setArgV0's patch window.

_orig:
    ldp  x2, x3, [sp, #16]
    ldp  x0, x1, [sp]
    add  sp, sp, #80
    ldr  x9, _orig_hook_slot
    br   x9

_orig_hook_slot:
    .8byte 0
_stage_path:
    .space 52, 0x00

    .space 368 - (. - _start), 0x00
