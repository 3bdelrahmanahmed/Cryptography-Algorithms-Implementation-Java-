import java.math.BigInteger;
import java.util.Random;
import java.util.Scanner;

public class DS_Elgamal {

    public static final BigInteger TWO = BigInteger.TWO;

    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);

        // Generate a safe prime p and a primitive root alpha
        BigInteger p = getPrime(8, 40, new Random());
        BigInteger alpha = getPrimitiveRoot(p);
        BigInteger d = randNum(p.subtract(BigInteger.TWO), new Random()); // private key: 1 < d < p-1
        BigInteger beta = squareAndMultiply(alpha, d, p); // public key: beta = alpha^d mod p

        // Output generated keys
        System.out.println("p = " + p);
        System.out.println("alpha = " + alpha);
        System.out.println("Private key d = " + d);
        System.out.println("Public key beta = " + beta);

        // Input message
        System.out.print("Enter message x: ");
        BigInteger x = sc.nextBigInteger();

        // Signing
        BigInteger pMinus1 = p.subtract(BigInteger.ONE);
        BigInteger kE;
        do {
            kE = randNum(pMinus1, new Random());
        } while (!kE.gcd(pMinus1).equals(BigInteger.ONE));

        BigInteger r = squareAndMultiply(alpha, kE, p);
        BigInteger kEInv = extendedEuclidean(kE, pMinus1);
        BigInteger s = (x.subtract(d.multiply(r))).multiply(kEInv).mod(pMinus1);
        if (s.signum() < 0) s = s.add(pMinus1);

        System.out.println("\nSignature:");
        System.out.println("r = " + r);
        System.out.println("s = " + s);

        // Verification
        BigInteger left = squareAndMultiply(beta, r, p).multiply(squareAndMultiply(r, s, p)).mod(p);
        BigInteger right = squareAndMultiply(alpha, x, p);
        System.out.println("\nVerification:");
        System.out.println("Left  = " + left);
        System.out.println("Right = " + right);
        System.out.println(left.equals(right) ? "Signature is valid." : "Signature is invalid.");
    }

    public static BigInteger squareAndMultiply(BigInteger base, BigInteger exp, BigInteger mod) {
        BigInteger res = BigInteger.ONE;
        while (exp.compareTo(BigInteger.ZERO) > 0) {
            if (exp.mod(TWO).equals(BigInteger.ONE)) {
                res = res.multiply(base).mod(mod);
            }
            base = base.multiply(base).mod(mod);
            exp = exp.divide(TWO);
        }
        return res;
    }

    public static BigInteger extendedEuclidean(BigInteger a, BigInteger m) {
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

        if (x1.compareTo(BigInteger.ZERO) < 0)
            x1 = x1.add(m0);

        return x1;
    }

    public static BigInteger randNum(BigInteger N, Random rng) {
        BigInteger r;
        do {
            r = new BigInteger(N.bitLength() + 16, rng).mod(N);
        } while (r.compareTo(BigInteger.ZERO) == 0);
        return r;
    }

    public static BigInteger getPrime(int bits, int certainty, Random rng) {
        BigInteger pPrime = new BigInteger(bits, certainty, rng);
        BigInteger p = pPrime.multiply(TWO).add(BigInteger.ONE);
        while (!p.isProbablePrime(certainty)) {
            pPrime = new BigInteger(bits, certainty, rng);
            p = pPrime.multiply(TWO).add(BigInteger.ONE);
        }
        return p;
    }

    public static BigInteger getPrimitiveRoot(BigInteger p) {
        BigInteger phi = p.subtract(BigInteger.ONE);
        for (BigInteger g = TWO; g.compareTo(p) < 0; g = g.add(BigInteger.ONE)) {
            boolean isPrimitive = true;
            for (BigInteger f = TWO; f.compareTo(phi) <= 0; f = f.add(BigInteger.ONE)) {
                if (phi.mod(f).equals(BigInteger.ZERO)) {
                    if (squareAndMultiply(g, phi.divide(f), p).equals(BigInteger.ONE)) {
                        isPrimitive = false;
                        break;
                    }
                }
            }
            if (isPrimitive) return g;
        }
        return TWO;
    }
}
