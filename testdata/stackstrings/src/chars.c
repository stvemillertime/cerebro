/* Stack string built one character at a time: the classic hand-written form. */
extern void sink(const void *);

void chars(void) {
    char s[13];
    s[0] = 'k'; s[1] = 'e'; s[2] = 'r'; s[3] = 'n'; s[4] = 'e'; s[5] = 'l';
    s[6] = '3'; s[7] = '2'; s[8] = '.'; s[9] = 'd'; s[10] = 'l'; s[11] = 'l';
    s[12] = 0;
    sink(s);
}
