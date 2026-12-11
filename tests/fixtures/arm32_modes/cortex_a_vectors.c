/* C side of cortex_a_vectors.S: functions reached by `bl` from the vector
 * handlers and the reset path, one reached only by an `ldr pc` literal, one
 * only through a relocated pointer in .data, and CP15 accessors. A32
 * throughout (-marm), position-dependent code linked -pie as u-boot is
 * (-fno-pic -mword-relocations). */
volatile unsigned sink;

__attribute__((noinline)) void do_undefined(unsigned *regs) { sink = regs[0] + 1; }

__attribute__((noinline)) unsigned char low_byte(unsigned x) { return (unsigned char)(x + 3); }

__attribute__((noinline)) unsigned via_table(unsigned x) { return x + 77; }

unsigned (*volatile table[1])(unsigned) = {via_table};

__attribute__((noinline)) unsigned read_sctlr(void) {
    unsigned value;
    __asm__ volatile("mrc p15, 0, %0, c1, c0, 0" : "=r"(value));
    return value;
}

__attribute__((noinline)) void write_vbar(unsigned value) {
    __asm__ volatile("mcr p15, 0, %0, c12, c0, 0" : : "r"(value));
}

void board_init(void) {
    sink = low_byte(sink) + table[0](5) + read_sctlr();
    write_vbar(0x1000);
}

__attribute__((noreturn)) void finish(void) {
    for (;;) {
        sink = sink + 2;
    }
}
