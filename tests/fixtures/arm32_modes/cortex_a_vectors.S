/* An ARMv7-A exception vector table at the entry point, in the style of
 * u-boot's arch/arm/lib/vectors.S and cpu/armv7/start.S: the reset vector
 * branches, the others load their handler from a literal (`ldr pc`). The
 * reset path reads and writes CP15 before it calls C, and leaves through an
 * `ldr pc` of a C function. */
	.syntax unified
	.arm
	.section .text.vectors, "ax"
	.global _start
_start:
	b	reset
	ldr	pc, _undefined
	ldr	pc, _supervisor
	ldr	pc, _prefetch
	ldr	pc, _data
	nop
	ldr	pc, _irq
	ldr	pc, _fiq
_undefined:	.word	undefined_handler
_supervisor:	.word	hang
_prefetch:	.word	hang
_data:		.word	hang
_irq:		.word	hang
_fiq:		.word	hang

undefined_handler:
	sub	sp, sp, #72
	stmia	sp, {r0-r12}
	mov	r0, sp
	bl	do_undefined
hang:
	b	hang

reset:
	mrs	r0, cpsr
	orr	r0, r0, #0xc0
	msr	cpsr_c, r0
	mrc	p15, 0, r0, c1, c0, 0	@ SCTLR
	bic	r0, r0, #0x2000		@ V: low vectors
	mcr	p15, 0, r0, c1, c0, 0
	mov	r0, #0
	mcr	p15, 0, r0, c7, c5, 6	@ BPIALL
	bl	board_init
	ldr	pc, =finish
