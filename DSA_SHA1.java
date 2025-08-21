import java.math.BigInteger;
import java.util.Arrays;
import java.util.Random;
import java.util.Scanner;

public class DSA {
    static final BigInteger ONE = BigInteger.ONE;
    static final BigInteger TWO = new BigInteger("2");
    static final int L = 512; // p bit length
    static final int N = 160; // q bit length
    static Random random = new Random();

    static BigInteger p, q, g, x, y; // DSA params

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.print("Enter your message: ");
        String message = scanner.nextLine();

        generateKeys();

        System.out.println("p = " + p);
        System.out.println("q = " + q);
        System.out.println("g = " + g);
        System.out.println("Private key x = " + x);
        System.out.println("Public key y = " + y);

        BigInteger[] signature = generateSignature(message);
        System.out.println("Signature (r, s): " + Arrays.toString(signature));

        boolean isValid = verifySignature(message, signature[0], signature[1]);
        System.out.println("Signature valid: " + isValid);
    }

    static void generateKeys() {
        // Generate q (160-bit prime)
        q = getPrime(N, 40);

        // Generate p such that p-1 % q == 0
        while (true) {
            BigInteger k = new BigInteger(L - N, random);
            p = q.multiply(k).add(ONE);
            if (p.isProbablePrime(40)) break;
        }

        // Generate g
        BigInteger h;
        do {
            h = randBetween(TWO, p.subtract(ONE));
            g = squareAndMultiply(h, p.subtract(ONE).divide(q), p);
        } while (g.compareTo(ONE) <= 0);

        // Private key x, Public key y
        x = randBetween(TWO, q.subtract(ONE));
        y = squareAndMultiply(g, x, p);
    }

    static BigInteger[] generateSignature(String message) {
        BigInteger k, r, s;
        BigInteger H = sha1(message);

        do {
            do {
                k = randBetween(TWO, q.subtract(ONE));
                r = squareAndMultiply(g, k, p).mod(q);
            } while (r.equals(BigInteger.ZERO));

            BigInteger kInv = extendedEuclidean(k, q);
            s = kInv.multiply(H.add(x.multiply(r))).mod(q);
        } while (s.equals(BigInteger.ZERO));

        return new BigInteger[]{r, s};
    }

    static boolean verifySignature(String message, BigInteger r, BigInteger s) {
        if (r.compareTo(BigInteger.ZERO) <= 0 || r.compareTo(q) >= 0 ||
                s.compareTo(BigInteger.ZERO) <= 0 || s.compareTo(q) >= 0) {
            return false;
        }

        BigInteger H = sha1(message);
        BigInteger w = extendedEuclidean(s, q);
        BigInteger u1 = H.multiply(w).mod(q);
        BigInteger u2 = r.multiply(w).mod(q);

        BigInteger v = squareAndMultiply(g, u1, p)
                .multiply(squareAndMultiply(y, u2, p)).mod(p).mod(q);

        return v.equals(r);
    }

    static BigInteger sha1(String input) {
        byte[] msg = input.getBytes();
        int origLen = msg.length * 8;

        // Padding
        int padLen = (448 - (origLen + 1) % 512 + 512) % 512;
        int totalLen = origLen + 1 + padLen + 64;
        byte[] padded = new byte[totalLen / 8];
        System.arraycopy(msg, 0, padded, 0, msg.length);
        padded[msg.length] = (byte) 0x80;
        long lenBits = origLen;
        for (int i = 0; i < 8; i++) {
            padded[padded.length - 1 - i] = (byte) (lenBits >>> (8 * i));
        }

        // Initialize SHA-1 constants
        int[] h = {
                0x67452301, 0xEFCDAB89, 0x98BADCFE,
                0x10325476, 0xC3D2E1F0
        };

        // Process 512-bit blocks
        for (int i = 0; i < padded.length; i += 64) {
            int[] w = new int[80];
            for (int j = 0; j < 16; j++) {
                w[j] = ((padded[i + 4 * j] & 0xff) << 24) |
                        ((padded[i + 4 * j + 1] & 0xff) << 16) |
                        ((padded[i + 4 * j + 2] & 0xff) << 8) |
                        (padded[i + 4 * j + 3] & 0xff);
            }
            for (int j = 16; j < 80; j++) {
                w[j] = Integer.rotateLeft(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
            }

            int a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];

            for (int j = 0; j < 80; j++) {
                int f, k;
                if (j < 20) {
                    f = (b & c) | ((~b) & d);
                    k = 0x5A827999;
                } else if (j < 40) {
                    f = b ^ c ^ d;
                    k = 0x6ED9EBA1;
                } else if (j < 60) {
                    f = (b & c) | (b & d) | (c & d);
                    k = 0x8F1BBCDC;
                } else {
                    f = b ^ c ^ d;
                    k = 0xCA62C1D6;
                }
                int temp = Integer.rotateLeft(a, 5) + f + e + k + w[j];
                e = d;
                d = c;
                c = Integer.rotateLeft(b, 30);
                b = a;
                a = temp;
            }

            h[0] += a;
            h[1] += b;
            h[2] += c;
            h[3] += d;
            h[4] += e;
        }

        // Combine to BigInteger
        StringBuilder hex = new StringBuilder();
        for (int value : h) {
            hex.append(String.format("%08x", value));
        }
        return new BigInteger(hex.toString(), 16);
    }

    static BigInteger squareAndMultiply(BigInteger base, BigInteger exp, BigInteger mod) {
        BigInteger res = ONE;
        while (exp.compareTo(BigInteger.ZERO) > 0) {
            if (exp.mod(TWO).equals(ONE)) {
                res = res.multiply(base).mod(mod);
            }
            base = base.multiply(base).mod(mod);
            exp = exp.divide(TWO);
        }
        return res;
    }

    static BigInteger extendedEuclidean(BigInteger a, BigInteger m) {
        BigInteger m0 = m, t, q;
        BigInteger x0 = BigInteger.ZERO, x1 = BigInteger.ONE;
        if (m.equals(BigInteger.ONE)) return BigInteger.ZERO;
        while (a.compareTo(BigInteger.ONE) > 0) {
            q = a.divide(m);
            t = m;
            m = a.mod(m);
            a = t;
            t = x0;
            x0 = x1.subtract(q.multiply(x0));
            x1 = t;
        }
        return x1.compareTo(BigInteger.ZERO) < 0 ? x1.add(m0) : x1;
    }

    static BigInteger getPrime(int bits, int certainty) {
        BigInteger p;
        do {
            p = new BigInteger(bits, certainty, random);
        } while (!p.isProbablePrime(certainty));
        return p;
    }

    static BigInteger randBetween(BigInteger min, BigInteger max) {
        BigInteger r;
        do {
            r = new BigInteger(max.bitLength(), random);
        } while (r.compareTo(min) < 0 || r.compareTo(max) > 0);
        return r;
    }
}
