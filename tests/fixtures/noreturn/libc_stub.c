/* Stands in for the C library at link time: the fixtures import these names
 * and are never run. */
void exit(int c) { for (;;) ; }
int fputs(const char *s, void *f) { return 0; }
int puts(const char *s) { return 0; }
void *malloc(unsigned long n) { return 0; }
void free(void *p) {}
char *strdup(const char *s) { return 0; }
void *stderr;
void (*stop_handler)(int);
