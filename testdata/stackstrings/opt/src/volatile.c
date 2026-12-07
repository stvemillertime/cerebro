/* The same into a volatile buffer, which keeps one store per character at every level. */
extern void sink(const void *);

void build(void) {
    volatile char s[13];
    s[0] = 'V'; s[1] = 'i'; s[2] = 'r'; s[3] = 't'; s[4] = 'u'; s[5] = 'a';
    s[6] = 'l'; s[7] = 'A'; s[8] = 'l'; s[9] = 'l'; s[10] = 'o'; s[11] = 'c';
    s[12] = 0;
    sink((const void *)s);
}
