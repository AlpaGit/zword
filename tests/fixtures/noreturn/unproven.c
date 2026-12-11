/* A call that is the last instruction of its function, to a callee that is
 * not proven not to return: `stop` ends in a jump through a pointer, so
 * nothing in the image says where it goes. The compiler knows it does not
 * return (the attribute) and puts nothing after the call; the bytes that
 * follow are padding and the next function. */
typedef unsigned long size_t;
int puts(const char *);
void *malloc(size_t);
void free(void *);
extern void (*stop_handler)(int) __attribute__((noreturn));

__attribute__((noinline, noreturn)) void stop(int code) { stop_handler(code); }

__attribute__((noinline)) void *checked_alloc(size_t n) {
    void *p = malloc(n);
    if (p)
        return p;
    stop(3);
}

__attribute__((noinline)) void unrelated_next(void) { puts("unrelated_next runs"); }

int main(int argc, char **argv) {
    unrelated_next();
    free(checked_alloc((size_t)argc));
    return 0;
}
