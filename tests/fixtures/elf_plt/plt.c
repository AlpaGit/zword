/* The reproduction of issue #25, with the two C library headers replaced by
 * the declarations it uses so that it builds without a C library. */
typedef unsigned long size_t;
void *malloc(size_t);
void free(void *);
char *strdup(const char *);

struct obj {
    int refs;
    char *name;
};

void obj_release(struct obj *o) {
    if (o && --o->refs == 0) {
        free(o->name);
        free(o);
    }
}

struct obj *obj_new(const char *name) {
    struct obj *o = malloc(sizeof *o);
    if (!o)
        return 0;
    o->refs = 1;
    o->name = strdup(name);
    if (!o->name) {
        obj_release(o);
        return 0;
    }
    return o;
}

void obj_rename(struct obj *o, const char *name) {
    char *n = strdup(name);
    if (!n) {
        obj_release(o);
        return;
    }
    free(o->name);
    o->name = n;
}
