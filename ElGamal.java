//package elgamal;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.Scanner;

public final class ElGamal {

    public static BigInteger TWO = new BigInteger("2");

    public static BigInteger squareAndMultiply(BigInteger base, BigInteger exp, BigInteger mod) {
        BigInteger res = BigInteger.ONE;
        while (exp.compareTo(BigInteger.ZERO) > 0) {
            if (exp.mod(BigInteger.TWO).equals(BigInteger.ONE)) {
                res = res.multiply(base).mod(mod);
            }
            base = base.multiply(base).mod(mod);
            exp = exp.divide(BigInteger.TWO);
        }
        return res;
    }

    public static BigInteger extendedEuclidean(BigInteger a, BigInteger m) {
        BigInteger m0 = m, t, q;
        BigInteger x0 = BigInteger.ZERO, x1 = BigInteger.ONE;
        if (m.equals(BigInteger.ONE)) {
            return BigInteger.ZERO;
        }
        while (a.compareTo(BigInteger.ONE) > 0) {
            q = a.divide(m);
            t = m;
            m = a.mod(m);
            a = t;
            t = x0;
            x0 = x1.subtract(q.multiply(x0));
            x1 = t;
        }
        if (x1.compareTo(BigInteger.ZERO) < 0) {
            x1 = x1.add(m0);
        }
        return x1;
    }

    public static List<List<BigInteger>> generateKeys(int size) {
        BigInteger p = getPrime(size, 40, new Random());
        BigInteger pPrime = p.subtract(BigInteger.ONE).divide(TWO);
        BigInteger alpha = randNum(p, new Random());
        while (!squareAndMultiply(alpha, pPrime, p).equals(BigInteger.ONE)) {
            if (squareAndMultiply(alpha, pPrime.multiply(TWO), p).equals(BigInteger.ONE)) {
                alpha = squareAndMultiply(alpha, TWO, p);
            } else {
                alpha = randNum(p, new Random());
            }
        }
        BigInteger d = randNum(pPrime.subtract(BigInteger.ONE), new Random());
        BigInteger beta = squareAndMultiply(alpha, d, p);
        List<BigInteger> pubKey = new ArrayList<>(Arrays.asList(p, alpha, beta));
        List<BigInteger> privKey = new ArrayList<>(Arrays.asList(p, d));
        return new ArrayList<>(Arrays.asList(pubKey, privKey));
    }

    public static List<BigInteger> encrypt(BigInteger p, BigInteger alpha, BigInteger beta, BigInteger message) {
        BigInteger pPrime = p.subtract(BigInteger.ONE).divide(TWO);
        BigInteger r = randNum(pPrime, new Random());
        BigInteger maskingKey = squareAndMultiply(beta, r, p);
        BigInteger ephemeralKey = squareAndMultiply(alpha, r, p);
        return new ArrayList<>(Arrays.asList(ephemeralKey, maskingKey.multiply(squareAndMultiply(alpha, message, p)).mod(p)));
    }

    public static BigInteger decrypt(BigInteger p, BigInteger privKey, BigInteger alpha, BigInteger ephemeralKey, BigInteger encryptedMessage) {
        BigInteger maskingKey = squareAndMultiply(ephemeralKey, privKey, p);
        BigInteger maskingKeyInverse = extendedEuclidean(maskingKey, p);
        BigInteger gm = encryptedMessage.multiply(maskingKeyInverse).mod(p);
        BigInteger message = BigInteger.ONE;
        BigInteger gmPrime = squareAndMultiply(alpha, message, p);
        while (!gmPrime.equals(gm)) {
            message = message.add(BigInteger.ONE);
            gmPrime = squareAndMultiply(alpha, message, p);
        }
        return message;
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

    public static BigInteger randNum(BigInteger N, Random rng) {
        return new BigInteger(N.bitLength() + 100, rng).mod(N);
    }

    public static boolean isValidNumber(String input) {
        try {
            new BigInteger(input);
            return true;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        boolean repeat = true;

        while (repeat) {
            System.out.print("Enter a message to encrypt (must be a number): ");
            String input = scanner.nextLine();
            while (!isValidNumber(input)) {
                System.out.println("Invalid input. Please enter a valid number.");
                System.out.print("Enter a message to encrypt (must be a number): ");
                input = scanner.nextLine();
            }
            BigInteger message = new BigInteger(input);
            List<List<BigInteger>> keys = generateKeys(200);
            BigInteger p = keys.get(0).get(0);
            BigInteger alpha = keys.get(0).get(1);
            BigInteger beta = keys.get(0).get(2);
            System.out.println("\nPublic Key: ");
            System.out.println("p = " + p);
            System.out.println("alpha = " + alpha);
            System.out.println("beta = " + beta);
            BigInteger privP = keys.get(1).get(0);
            BigInteger privKey = keys.get(1).get(1);
            System.out.println("\nPrivate Key: ");
            System.out.println("p = " + privP);
            System.out.println("privKey = " + privKey);
            List<BigInteger> encrypted = encrypt(p, alpha, beta, message);
            System.out.println("\nEncryption: ");
            System.out.println("ephemeralKey = " + encrypted.get(0));
            System.out.println("maskedMessage = " + encrypted.get(1));
            System.out.println("\nDecrypted: " + decrypt(privP, privKey, alpha, encrypted.get(0), encrypted.get(1)));
            System.out.print("\nDo you want to encrypt another message? (yes/no): ");
            String response = scanner.nextLine().trim().toLowerCase();
            if (!response.equals("yes")) {
                repeat = false;
            }
        }
        scanner.close();
    }
}
