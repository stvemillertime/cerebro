/* UTF-16 stack string built one character at a time. */
extern void sink(const void *);

void wide(void) {
    unsigned short s[8];
    s[0] = 'c'; s[1] = 'm'; s[2] = 'd'; s[3] = '.'; s[4] = 'e'; s[5] = 'x'; s[6] = 'e';
    s[7] = 0;
    sink(s);
}
