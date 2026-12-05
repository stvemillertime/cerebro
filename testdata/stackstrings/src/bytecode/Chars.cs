/* Strings built in arrays one element at a time, for .NET (CIL). */
public class Chars {
    public static char[] chars() {
        char[] s = new char[12];
        s[0] = 'k'; s[1] = 'e'; s[2] = 'r'; s[3] = 'n'; s[4] = 'e'; s[5] = 'l';
        s[6] = '3'; s[7] = '2'; s[8] = '.'; s[9] = 'd'; s[10] = 'l'; s[11] = 'l';
        return s;
    }

    public static byte[] init() {
        byte[] s = new byte[14];
        s[0] = (byte)'V'; s[1] = (byte)'i'; s[2] = (byte)'r'; s[3] = (byte)'t'; s[4] = (byte)'u'; s[5] = (byte)'a'; s[6] = (byte)'l';
        s[7] = (byte)'A'; s[8] = (byte)'l'; s[9] = (byte)'l'; s[10] = (byte)'o'; s[11] = (byte)'c'; s[12] = (byte)'E'; s[13] = (byte)'x';
        return s;
    }

    public static void Main() { }
}
