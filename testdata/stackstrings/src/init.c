/* Local array initialised from a literal: optimising compilers turn this into immediate stores. */
extern void sink(const void *);

void init(void) {
    char s[] = "VirtualAllocEx";
    sink(s);
}
