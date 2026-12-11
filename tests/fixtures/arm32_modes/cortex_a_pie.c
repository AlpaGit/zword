/* A stripped ARMv7-A position-independent image whose only references to two
 * functions are relocated pointers in a table: the T32 function's pointer has
 * bit 0 set (an R_ARM_RELATIVE word), the A32 function's does not. Nothing
 * calls either directly. */
__attribute__((noinline, target("thumb"))) int via_pointer(int x) { return x * 5 - 3; }

__attribute__((noinline, target("arm"))) int arm_pointed(int x) { return x + 77; }

int (*volatile table[2])(int) = {via_pointer, arm_pointed};

volatile int sink;

__attribute__((target("arm"), noreturn)) void _start(void) {
    sink = table[0](1) + table[1](2);
    for (;;) {
    }
}
