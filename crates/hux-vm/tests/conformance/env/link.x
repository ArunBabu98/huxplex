/* The HuxVM address map, for the conformance builds (crates/hux-vm/src/profile.rs).
 *
 * Code is execute-only at CODE_BASE; data and bss are read-write from DATA_BASE. The stack is not
 * placed here: the container declares its length, and the VM puts it below STACK_TOP and sets
 * `sp` before the first instruction. elf2hxrv.py checks that the ELF has exactly this shape.
 */
ENTRY(_start)

SECTIONS
{
  . = 0x10000000;               /* CODE_BASE */
  .text : { *(.text._start) *(.text .text.*) }

  . = 0x00010000;               /* DATA_BASE */
  .rodata : { *(.rodata .rodata.*) *(.srodata .srodata.*) }
  .data   : { *(.data .data.*) *(.sdata .sdata.*) }
  .bss    : { *(.bss .bss.*) *(.sbss .sbss.*) *(COMMON) }

  /DISCARD/ : { *(.eh_frame) *(.eh_frame_hdr) *(.comment) *(.riscv.attributes) }
}
