/* A program with a function nothing calls (hidden_square): once the
 * symbols and function starts are gone, no table names its start. */
__attribute__((noinline)) int add_one(int value) { return value + 1; }

int main(int argc, char **argv) {
    (void)argv;
    return add_one(argc);
}

__attribute__((noinline, used)) int hidden_square(int value) { return value * value + 7; }
