/* A stripped Cortex-M3 image: vector table at the start of flash with an odd
 * (Thumb) reset handler, a Thumb entry, two functions the entry calls, and one
 * function nothing calls (reached only with --assume-entry). */
typedef void (*handler)(void);
extern unsigned int stack_top;
void reset_handler(void);
void spin_handler(void);

__attribute__((section(".vectors"), used)) const handler vectors[4] = {
    (handler)&stack_top, reset_handler, spin_handler, spin_handler};

volatile int sink;

__attribute__((noinline)) int scale(int x) { return x * 3 + 7; }

__attribute__((noinline)) int distance(int a, int b) { return a > b ? a - b : b - a; }

__attribute__((noinline, used)) int uncalled(int x) { return (x ^ 0x5a) + 0x100; }

void spin_handler(void) {
    for (;;) {
    }
}

void reset_handler(void) {
    sink = scale(sink);
    sink = distance(sink, 5);
    for (;;) {
    }
}
