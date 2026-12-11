/* A stripped ARMv7-A image (A32 entry) with A32 functions reached by BL and one
 * T32 function reached by BLX, so a function's mode follows from the encoding
 * of the call that reaches it. Nothing else in the file names a mode. */
volatile int sink;

__attribute__((noinline, target("arm"))) int add_bias(int x) { return x + 0x1234; }

__attribute__((noinline, target("thumb"))) int thumb_mix(int a, int b) { return (a << 2) - b; }

__attribute__((noinline, target("arm"), noreturn)) void _start(void) {
    sink = add_bias(sink);
    sink = thumb_mix(sink, 9);
    for (;;) {
    }
}
