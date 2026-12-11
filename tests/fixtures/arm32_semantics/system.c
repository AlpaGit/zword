/* Cortex-M3 system instructions for the ARM32 semantics tests, in the
 * shapes an RTOS port uses them (FreeRTOS's ARM_CM3 port: starting the
 * first task, entering a critical section). Never run. */

typedef unsigned int u32;

__attribute__((noinline)) void start_first_task(void)
{
    __asm__ volatile(
        "ldr r0, =0xe000ed08\n"
        "ldr r0, [r0]\n"
        "ldr r0, [r0]\n"
        "msr msp, r0\n"
        "cpsie i\n"
        "cpsie f\n"
        "dsb\n"
        "isb\n"
        "svc 0\n"
        "nop\n" ::: "r0", "memory");
}

__attribute__((noinline)) u32 enter_critical(void)
{
    u32 old;
    __asm__ volatile("mrs %0, basepri" : "=r"(old));
    __asm__ volatile("msr basepri, %0\n isb\n dsb" ::"r"(0x50) : "memory");
    return old;
}

__attribute__((noinline)) u32 primask(void)
{
    u32 value;
    __asm__ volatile("mrs %0, primask" : "=r"(value));
    return value;
}

__attribute__((noinline)) void set_psp(u32 value)
{
    __asm__ volatile("msr psp, %0" ::"r"(value));
}

__attribute__((noinline)) void breakpoint(void) { __asm__ volatile("bkpt #3"); }

__attribute__((noinline)) void events(void) { __asm__ volatile("sev\n wfe\n yield"); }

__attribute__((noinline)) u32 syscall2(u32 a, u32 b)
{
    register u32 r0 __asm__("r0") = a;
    register u32 r1 __asm__("r1") = b;
    __asm__ volatile("svc #2" : "+r"(r0) : "r"(r1) : "memory");
    return r0 + 1;
}

void reset_handler(void)
{
    start_first_task();
}

extern u32 _stack_top;

__attribute__((section(".vectors"), used)) void *const vectors[2] = {
    &_stack_top,
    (void *)reset_handler,
};
