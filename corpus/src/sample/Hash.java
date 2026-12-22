package sample;

public final class Hash {
    private Hash() {
    }

    public static int mix(int value) {
        int x = value;
        x ^= x >>> 16;
        x *= 0x7feb352d;
        x ^= x >>> 15;
        x *= 0x846ca68b;
        x ^= x >>> 16;
        return x;
    }

    public static long mix(long value) {
        long x = value;
        x ^= x >>> 33;
        x *= 0xff51afd7ed558ccdL;
        x ^= x >>> 33;
        x *= 0xc4ceb9fe1a85ec53L;
        x ^= x >>> 33;
        return x;
    }

    public static String encode(String input, int seed) {
        byte[] bytes = input.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        char[] out = new char[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            int k = mix(seed + i * 31);
            int v = (bytes[i] ^ (k & 0x7f)) & 0xff;
            out[i] = (char) ('\u0400' + (v & 0x7f));
        }
        return new String(out);
    }

    public static String decode(String input, int seed) {
        char[] chars = input.toCharArray();
        byte[] out = new byte[chars.length];
        for (int i = 0; i < chars.length; i++) {
            int k = mix(seed + i * 31);
            int v = ((chars[i] - '\u0400') ^ (k & 0x7f)) & 0x7f;
            out[i] = (byte) v;
        }
        return new String(out, java.nio.charset.StandardCharsets.UTF_8);
    }
}
