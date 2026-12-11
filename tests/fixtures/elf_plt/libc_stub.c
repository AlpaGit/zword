/* Stands in for the C library at link time: the fixtures import these names
 * and are never run. */
void *malloc(unsigned long n) { return 0; }
void free(void *p) {}
char *strdup(const char *s) { return 0; }
