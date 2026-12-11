/* A small freestanding Cortex-M4F program for the ARM32 GCC tests. It is
 * never run: zword decompiles the stripped ELF images built from it. */

typedef unsigned int u32;
typedef int i32;
typedef unsigned long long u64;
typedef long long i64;

volatile u32 sink;
volatile float fsink;
volatile double dsink;

__attribute__((noinline)) u32 read_byte(u32 *out, u32 reg);

/* A call and one stack local and no callee-saved register: GCC saves only
 * LR (`push {lr}`) and returns with `ldr.w pc, [sp], #4`. */
__attribute__((noinline)) u32 read_register(u32 reg)
{
    u32 value;
    if (read_byte(&value, reg) == 0)
        return 0;
    return value & 0xff;
}

__attribute__((noinline)) u32 read_byte(u32 *out, u32 reg)
{
    *out = reg * 7;
    return reg != 3;
}

__attribute__((noinline)) u32 mul_add(u32 a, u32 b, u32 c) { return a * b + c; }
__attribute__((noinline)) u32 mul_sub(u32 a, u32 b, u32 c) { return c - a * b; }
__attribute__((noinline)) u32 mul3(u32 a, u32 b, u32 c) { return a * b * c; }
__attribute__((noinline)) u64 umul_wide(u32 a, u32 b) { return (u64)a * b; }
__attribute__((noinline)) i64 smul_wide(i32 a, i32 b) { return (i64)a * b; }
__attribute__((noinline)) u64 umul_acc(u64 acc, u32 a, u32 b) { return acc + (u64)a * b; }
__attribute__((noinline)) i64 smul_acc(i64 acc, i32 a, i32 b) { return acc + (i64)a * b; }
__attribute__((noinline)) u32 udivide(u32 a, u32 b) { return a / b; }
__attribute__((noinline)) i32 sdivide(i32 a, i32 b) { return a / b; }
__attribute__((noinline)) u32 uremainder(u32 a, u32 b) { return a % b; }

__attribute__((noinline)) float fmix(float a, float b, float c) { return (a + b) * c - a / b; }
__attribute__((noinline)) double dmix(double a, double b) { return a * b + a / b - b; }
__attribute__((noinline)) i32 fless(float a, float b) { return a < b ? 1 : 2; }
__attribute__((noinline)) i32 dless(double a, double b) { return a < b ? 1 : 2; }
__attribute__((noinline)) float from_int(i32 a) { return (float)a * 0.5f; }
__attribute__((noinline)) i32 to_int(float a) { return (i32)a + 1; }
__attribute__((noinline)) u32 to_uint(float a) { return (u32)a; }
__attribute__((noinline)) double widen(float a) { return (double)a * 2.0; }
__attribute__((noinline)) float narrow(double a) { return (float)a; }
__attribute__((noinline)) void store_float(float *p, float v) { p[2] = v + 1.0f; }
__attribute__((noinline)) float load_float(const float *p) { return p[3] - p[1]; }
__attribute__((noinline)) u32 float_bits(float a) { union { float f; u32 u; } v = { a }; return v.u; }

void reset_handler(void)
{
    u32 total = read_register(5);
    total += mul_add(1, 2, 3) + mul_sub(4, 5, 6) + mul3(7, 8, 9);
    total += (u32)umul_wide(10, 11) + (u32)smul_wide(-12, 13);
    total += (u32)umul_acc(14, 15, 16) + (u32)smul_acc(17, -18, 19);
    total += udivide(100, 7) + (u32)sdivide(-100, 7) + uremainder(100, 7);
    float f = fmix(1.5f, 2.5f, 3.5f) + from_int(7) + narrow(dmix(1.25, 2.75)) + load_float((const float *)&fsink);
    total += (u32)fless(f, 2.0f) + (u32)dless(widen(f), 3.0) + (u32)to_int(f) + to_uint(f) + float_bits(f);
    store_float((float *)&fsink, f);
    sink = total;
    for (;;) {
    }
}

extern u32 _stack_top;

__attribute__((section(".vectors"), used)) static void *const vectors[] = {
    &_stack_top,
    (void *)reset_handler,
};
