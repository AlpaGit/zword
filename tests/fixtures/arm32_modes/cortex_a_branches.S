/* Functions that only a direct branch from another function reaches: tail
 * calls with no pop of LR right before them, in A32 and in T32. A branch
 * never changes the instruction set, so each target runs in the mode of the
 * code that branches to it. `arm_caller` also has a loop (a branch inside
 * the function), `next_caller` branches to the function that follows it,
 * inside its own extent, and `unpopped_caller` branches out after a call
 * without restoring LR, as code after a call that does not return can. */
	.syntax unified
	.text

	.arm
	.global	_start
	.type	_start, %function
_start:
	push	{r4, lr}
	mov	r0, #3
	bl	arm_caller
	blx	thumb_caller
	bl	next_caller
	bl	framed_caller
	bl	unpopped_caller
	pop	{r4, pc}

	.type	arm_tail, %function
arm_tail:				@ only `b arm_tail` in arm_caller
	add	r0, r0, #42
	bx	lr

	.type	arm_cond_tail, %function
arm_cond_tail:				@ only `bne arm_cond_tail` in arm_caller
	sub	r0, r0, #5
	bx	lr

	.type	popped_tail, %function
popped_tail:				@ only `b popped_tail` in framed_caller
	rsb	r0, r0, #9
	bx	lr

	.type	unpopped_target, %function
unpopped_target:			@ only `b unpopped_target` in unpopped_caller
	orr	r0, r0, #0x30
	bx	lr

	.thumb
	.thumb_func
	.type	thumb_tail, %function
thumb_tail:				@ only `b.w thumb_tail` in thumb_caller
	lsls	r0, r0, #3
	bx	lr

	.align	2
	.arm
	.type	arm_caller, %function
arm_caller:				@ a leaf: no frame, no pop
	mov	r1, #0
1:	add	r1, r1, #1			@ loop head, inside the function
	cmp	r1, r0
	blt	1b
	cmp	r0, #7
	bne	arm_cond_tail
	b	arm_tail

	.thumb
	.thumb_func
	.type	thumb_caller, %function
thumb_caller:
	adds	r0, r0, #1
	b.w	thumb_tail

	.align	2
	.arm
	.type	next_caller, %function
next_caller:
	add	r0, r0, r0
	b	next_tail

	.type	next_tail, %function
next_tail:				@ inside next_caller's extent
	eor	r0, r0, #0x55
	bx	lr

	.type	framed_caller, %function
framed_caller:				@ LR popped two instructions before the branch
	push	{r4, lr}
	bl	next_caller
	pop	{r4, lr}
	add	r0, r0, #1
	b	popped_tail

	.type	unpopped_caller, %function
unpopped_caller:			@ a call, then a branch out with LR not restored
	push	{r4, lr}
	bl	next_caller
	b	unpopped_target
