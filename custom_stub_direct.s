// Tiny setArgV0 stub for direct executable code-cave stage.
// xfinject writes the full stage into another executable libandroid_runtime
// function before forking; the child only needs a RW mailbox and a branch.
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

    // mailbox = mmap(NULL, 4096, RW, MAP_PRIVATE|MAP_ANON, -1, 0)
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
    str  x0, [sp, #56]

    ldr  x17, _stage_code_slot
    ldr  x16, [sp, #56]
    str  x17, [x16, #40]
    ldp  x2, x3, [sp, #16]
    ldp  x0, x1, [sp]
    add  sp, sp, #80
    br   x17

_orig:
    ldp  x2, x3, [sp, #16]
    ldp  x0, x1, [sp]
    add  sp, sp, #80
    ldr  x9, _orig_hook_slot
    br   x9

_orig_hook_slot:
    .8byte 0
_stage_code_slot:
    .8byte 0

    .space 368 - (. - _start), 0x00
