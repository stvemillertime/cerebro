/* "VirtualAlloc" as an initialiser: at -Os and -Oz clang takes the buffer's address before
   the first store and writes whole chunks through that register, on x86 last chunk first. */
extern void sink(const void *);

void build(void) {
    char s[] = "VirtualAlloc";
    sink(s);
}
