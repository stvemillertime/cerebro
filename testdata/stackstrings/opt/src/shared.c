/* "/bin/busybox" built one character at a time. GCC for MIPS merges the stores into words
   and loads each with lui and addiu; big-endian, "/bin" and "/bus" have the same upper
   half, which it loads once and adds each low half to. */
extern void sink(const void *);

void build(void) {
    char s[13];
    s[0] = '/'; s[1] = 'b'; s[2] = 'i'; s[3] = 'n'; s[4] = '/'; s[5] = 'b';
    s[6] = 'u'; s[7] = 's'; s[8] = 'y'; s[9] = 'b'; s[10] = 'o'; s[11] = 'x';
    s[12] = 0;
    sink(s);
}
