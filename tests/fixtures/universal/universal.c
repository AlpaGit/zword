/* A small program for the universal (fat) Mach-O fixture: each slice is
 * built from this file. */
int counter;

__attribute__((noinline)) int add_one(int value) { return value + 1; }

__attribute__((noinline)) int twice(int value) { return add_one(value) + add_one(value); }

int main(void) {
    counter = twice(counter);
    return counter;
}
