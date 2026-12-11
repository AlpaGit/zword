/* A small freestanding Cortex-M3 program for the ARM32 semantics tests.
 * It is never run: zword decompiles its flash image. */

typedef unsigned int u32;

extern u32 _stack_top;

volatile u32 ticks;
volatile u32 sink;

static void (*volatile hook)(u32);

__attribute__((noinline)) void irq_off(void) { __asm__ volatile("cpsid i" ::: "memory"); }
__attribute__((noinline)) void irq_on(void) { __asm__ volatile("cpsie i" ::: "memory"); }
__attribute__((noinline)) void idle(void) { __asm__ volatile("wfi"); }

__attribute__((noinline)) u32 syscall1(u32 a)
{
    register u32 r0 __asm__("r0") = a;
    __asm__ volatile("svc #1" : "+r"(r0)::"memory");
    return r0;
}

__attribute__((noinline)) u32 sum(const u32 *values, u32 count)
{
    u32 total = 0;
    for (u32 i = 0; i < count; i++)
        total += values[i];
    return total;
}

__attribute__((noinline)) u32 checksum(u32 seed)
{
    u32 buffer[8];
    for (u32 i = 0; i < 8; i++)
        buffer[i] = seed * (i + 1);
    return sum(buffer, 8);
}

__attribute__((noinline)) u32 first_nonzero(const u32 *p)
{
    if (!p)
        return 0;
    while (*p == 0)
        p++;
    return *p;
}

__attribute__((noinline)) u32 classify(u32 x)
{
    switch (x) {
    case 0: return 11;
    case 1: return 23;
    case 2: return 37;
    case 3: return 41;
    case 4: return 59;
    case 5: return 61;
    default: return 0;
    }
}

__attribute__((noinline)) void call_hook(u32 v)
{
    void (*f)(u32) = hook;
    if (f)
        f(v);
}

__attribute__((noinline)) u32 locals(u32 a, u32 b)
{
    volatile u32 x = a + 1;
    volatile u32 y = b * 3;
    return x + y;
}

void reset_handler(void)
{
    irq_off();
    ticks = 0;
    irq_on();
    for (;;) {
        sink = checksum(ticks) + first_nonzero((const u32 *)&ticks) + classify(ticks & 7)
             + locals(ticks, sink) + syscall1(ticks);
        call_hook(sink);
        idle();
    }
}

void default_handler(void)
{
    for (;;) {
    }
}

void systick_handler(void) { ticks++; }

__attribute__((section(".vectors"), used)) void *const vectors[16] = {
    &_stack_top,
    (void *)reset_handler,
    (void *)default_handler,
    (void *)default_handler,
    (void *)default_handler,
    (void *)default_handler,
    (void *)default_handler,
    0,
    0,
    0,
    0,
    (void *)default_handler,
    (void *)default_handler,
    0,
    (void *)default_handler,
    (void *)systick_handler,
};
