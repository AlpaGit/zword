/* The reproduction of issue #24, with the two C library headers replaced by
 * the declarations it uses so that it builds without a C library:
 * die_oom -> die_msg -> leave -> exit, three calls deep before exit(). */
typedef unsigned long size_t;
extern void *stderr;
int fputs(const char *, void *);
int puts(const char *);
void exit(int) __attribute__((noreturn));
void *malloc(size_t);
void free(void *);

__attribute__((noinline, noreturn)) void leave(int code) { exit(code); }
__attribute__((noinline, noreturn)) void die_msg(const char *m) { fputs(m, stderr); leave(1); }
__attribute__((noinline, noreturn)) void die_oom(void) { die_msg("out of memory\n"); }

__attribute__((noinline)) void *xmalloc_like(size_t n) {
    void *p = malloc(n);
    if (p)
        return p;
    die_oom();
}

__attribute__((noinline)) void unrelated_next(void) { puts("unrelated_next runs"); }

int main(int argc, char **argv) {
    unrelated_next();
    free(xmalloc_like((size_t)argc));
    return 0;
}
