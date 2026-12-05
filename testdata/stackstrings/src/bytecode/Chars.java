/* Strings built in arrays one element at a time, for the JVM and (through d8) Dalvik. */
public class Chars {
    /* Explicit element stores into an array the caller owns: the hand-written form. (d8
       turns stores into an array it has just created into a data table, which is plain
       text in the file.) */
    static void chars(char[] s) {
        s[0] = 'k'; s[1] = 'e'; s[2] = 'r'; s[3] = 'n'; s[4] = 'e'; s[5] = 'l';
        s[6] = '3'; s[7] = '2'; s[8] = '.'; s[9] = 'd'; s[10] = 'l'; s[11] = 'l';
    }

    /* An array initialiser: javac stores each element in turn; d8 makes it a data table. */
    static byte[] init() {
        return new byte[] {'V', 'i', 'r', 't', 'u', 'a', 'l', 'A', 'l', 'l', 'o', 'c', 'E', 'x'};
    }
}
