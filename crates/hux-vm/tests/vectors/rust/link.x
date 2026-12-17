/* The memory layout of a HuxVM guest program (G4 · S9; from spike S0's).
 *
 * Code and data share one address space with split permissions: code is execute-only at
 * CODE_BASE, data read-write at DATA_BASE, and nothing is both. The stack is not in this file:
 * the VM places it, with a guard below it, and sets `sp` before entry.
 *
 * The two addresses are consensus constants of crates/hux-vm/src/profile.rs.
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
