import javax.swing.*;
import java.awt.*;
import java.awt.event.*;
import java.math.BigInteger;
import java.util.Random;

class CombinedRSA extends JFrame implements ActionListener {

    private JTextField pTextField, qTextField, plaintextField, encryptedField, decryptedField, pGeneratedField, qGeneratedField;
    private JButton generatePrimesButton, encryptButton, decryptButton;
    private JRadioButton randomPrimesRadio, enterPrimesRadio;
    private ButtonGroup primeOptionsGroup;
    private BigInteger p, q, n, phiN, e, d;

    public CombinedRSA() {
        setTitle("RSA Encryption/Decryption");
        setSize(500, 350);
        setDefaultCloseOperation(EXIT_ON_CLOSE);

        JPanel panel = new JPanel();
        panel.setLayout(new GridLayout(8, 2));

        randomPrimesRadio = new JRadioButton("Generate Random Primes");
        randomPrimesRadio.setSelected(true);
        enterPrimesRadio = new JRadioButton("Enter Primes");
        primeOptionsGroup = new ButtonGroup();
        primeOptionsGroup.add(randomPrimesRadio);
        primeOptionsGroup.add(enterPrimesRadio);

        panel.add(randomPrimesRadio);
        panel.add(enterPrimesRadio);

        JLabel pLabel = new JLabel("Enter prime number P:");
        pTextField = new JTextField();
        panel.add(pLabel);
        panel.add(pTextField);

        JLabel qLabel = new JLabel("Enter prime number Q:");
        qTextField = new JTextField();
        panel.add(qLabel);
        panel.add(qTextField);

        JLabel pGeneratedLabel = new JLabel("Generated prime P:");
        pGeneratedField = new JTextField();
        pGeneratedField.setEditable(false);
        panel.add(pGeneratedLabel);
        panel.add(pGeneratedField);

        JLabel qGeneratedLabel = new JLabel("Generated prime Q:");
        qGeneratedField = new JTextField();
        qGeneratedField.setEditable(false);
        panel.add(qGeneratedLabel);
        panel.add(qGeneratedField);

        JLabel plaintextLabel = new JLabel("Plaintext:");
        plaintextField = new JTextField();
        panel.add(plaintextLabel);
        panel.add(plaintextField);

        JLabel encryptedLabel = new JLabel("Encrypted:");
        encryptedField = new JTextField();
        encryptedField.setEditable(false);
        panel.add(encryptedLabel);
        panel.add(encryptedField);

        JLabel decryptedLabel = new JLabel("Decrypted:");
        decryptedField = new JTextField();
        decryptedField.setEditable(false);
        panel.add(decryptedLabel);
        panel.add(decryptedField);

        generatePrimesButton = new JButton("Generate Primes");
        encryptButton = new JButton("Encrypt");
        decryptButton = new JButton("Decrypt");

        generatePrimesButton.addActionListener(this);
        encryptButton.addActionListener(this);
        decryptButton.addActionListener(this);

        panel.add(generatePrimesButton);
        panel.add(encryptButton);
        panel.add(decryptButton);

        add(panel);
    }

    public void actionPerformed(ActionEvent e) {
        if (e.getSource() == generatePrimesButton) {
            if (randomPrimesRadio.isSelected()) {
                generateRandomPrimes();
            } else {
                generatePrimesFromInput();
            }
        } else if (e.getSource() == encryptButton) {
            encrypt();
        } else if (e.getSource() == decryptButton) {
            decrypt();
        }
    }

    private void generateRandomPrimes() {
        Random rnd = new Random();
        p = BigInteger.probablePrime(12, rnd);
        q = BigInteger.probablePrime(12, rnd);
        n = p.multiply(q);
        phiN = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        this.e = generateRandomE(phiN);
        this.d = e.modInverse(phiN);
        pGeneratedField.setText(p.toString());
        qGeneratedField.setText(q.toString());
        JOptionPane.showMessageDialog(this, "Generated primes and keys:\nN: " + n + "\nE: " + e + "\nD: " + d);
    }

    private void generatePrimesFromInput() {
        if (!pTextField.getText().isEmpty() && !qTextField.getText().isEmpty()) {
            p = new BigInteger(pTextField.getText());
            q = new BigInteger(qTextField.getText());
            n = p.multiply(q);
            phiN = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
            this.e = generateRandomE(phiN);
            this.d = e.modInverse(phiN);
            pGeneratedField.setText(p.toString());
            qGeneratedField.setText(q.toString());
            JOptionPane.showMessageDialog(this, "Generated primes and keys:\nN: " + n + "\nE: " + e + "\nD: " + d);
        } else {
            JOptionPane.showMessageDialog(this, "Please enter prime numbers P and Q.");
        }
    }

    private static BigInteger generateRandomE(BigInteger phiN) {
        Random rnd = new Random();
        BigInteger e;
        do {
            e = new BigInteger(phiN.bitLength() - 2, rnd).add(BigInteger.TWO);
        } while (!e.gcd(phiN).equals(BigInteger.ONE));
        return e;
    }

    private void encrypt() {
        if (n != null && e != null) {
            String plaintext = plaintextField.getText();
            StringBuilder encryptedText = new StringBuilder();
            for (int i = 0; i < plaintext.length(); i++) {
                char ch = plaintext.charAt(i);
                BigInteger plainNum = BigInteger.valueOf((int) ch);
                BigInteger encrypted = encrypt(plainNum, e, n);
                encryptedText.append(encrypted).append(" ");
            }
            encryptedField.setText(encryptedText.toString());
        } else {
            JOptionPane.showMessageDialog(this, "Primes and keys are not generated yet.");
        }
    }

    private void decrypt() {
        if (n != null && d != null) {
            String encryptedText = encryptedField.getText();
            StringBuilder decryptedText = new StringBuilder();
            String[] encryptedBlocks = encryptedText.split(" ");
            for (String block : encryptedBlocks) {
                if (!block.isEmpty()) {
                    BigInteger encryptedBigInt = new BigInteger(block);
                    BigInteger[] decryptedBlocks = decryptCRT(encryptedBigInt, d, p, q);
                    for (BigInteger decryptedBlock : decryptedBlocks) {
                        char decryptedChar = (char) decryptedBlock.intValue();
                        decryptedText.append(decryptedChar);
                    }
                }
            }
            decryptedField.setText(decryptedText.toString());
        } else {
            JOptionPane.showMessageDialog(this, "Primes and keys are not generated yet.");
        }
    }

    private static BigInteger[] decryptCRT(BigInteger ciphertext, BigInteger d, BigInteger p, BigInteger q) {
        if (p.bitLength() > 12 && q.bitLength() > 12) { // Check if primes are large enough for CRT
            BigInteger dp = d.mod(p.subtract(BigInteger.ONE));
            BigInteger dq = d.mod(q.subtract(BigInteger.ONE));
            BigInteger[] decryptedBlocks = new BigInteger[2];
            decryptedBlocks[0] = modExp(ciphertext,dp,p);
            decryptedBlocks[1] = modExp(ciphertext,dq,q);
            BigInteger invQ = q.modInverse(p);
            return new BigInteger[] { decryptedBlocks[1].subtract(decryptedBlocks[0]).multiply(invQ).multiply(p).add(decryptedBlocks[0]) };
        } else {
            // Fallback to standard modular exponentiation for small primes
            BigInteger decrypted = modExp(ciphertext,d,p.multiply(q));
            return new BigInteger[]{decrypted};
        }
    }
    public static BigInteger modExp(BigInteger base, BigInteger exponent, BigInteger modulus) {
        BigInteger result = BigInteger.ONE;
        base = base.mod(modulus);

        while (exponent.compareTo(BigInteger.ZERO) > 0) {
            // If the exponent is odd, multiply the result by the base
            if (exponent.testBit(0)) {
                result = result.multiply(base).mod(modulus);
            }
            // Square the base
            base = base.multiply(base).mod(modulus);
            // Right shift the exponent
            exponent = exponent.shiftRight(1);
        }

        return result;
    }
    private static BigInteger encrypt(BigInteger plaintext, BigInteger e, BigInteger n) {
        return modExp(plaintext, e, n);
    }

    public static void main(String[] args) {
        // Create and display the GUI on the Event Dispatch Thread
        SwingUtilities.invokeLater(new Runnable() {
            public void run() {
                new CombinedRSA().setVisible(true);
            }
        });
    }
}
