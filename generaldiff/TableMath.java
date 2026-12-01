package generaldiff;

import java.math.BigInteger;

/** I be straight arithmatic-ing it; and by it, i mean by binary */
public final class TableMath {
    private TableMath() {}

    public static BigInteger integer(String text) {
        if (!text.matches("[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+)")) {
            throw new IllegalArgumentException("Expected decimal or 0x integer: " + text);
        }
        boolean negative = text.startsWith("-");
        String magnitude = text.replaceFirst("^[+-]", "");
        BigInteger value =
                magnitude.matches("0[xX].*")
                        ? new BigInteger(magnitude.substring(2), 16)
                        : new BigInteger(magnitude);
        return negative ? value.negate() : value;
    }

    public static BigInteger decode(byte[] bytes, boolean bigEndian, boolean signed) {
        if (bytes.length < 1 || bytes.length > 8) {
            throw new IllegalArgumentException("Entry width must be 1..8 bytes");
        }
        byte[] ordered = bytes.clone();
        if (!bigEndian) {
            for (int leftIndex = 0, rightIndex = ordered.length - 1;
                    leftIndex < rightIndex;
                    leftIndex++, rightIndex--) {
                byte leftByte = ordered[leftIndex];
                ordered[leftIndex] = ordered[rightIndex];
                ordered[rightIndex] = leftByte;
            }
        }
        return signed ? new BigInteger(ordered) : new BigInteger(1, ordered);
    }

    public static BigInteger resolve(
            BigInteger base,
            BigInteger entry,
            BigInteger scale,
            BigInteger addend,
            int addressBits) {
        if (addressBits < 1 || addressBits > 64) {
            throw new IllegalArgumentException("Address width must be 1..64");
        }
        BigInteger maximum = BigInteger.ONE.shiftLeft(addressBits).subtract(BigInteger.ONE);
        if (base.signum() < 0 || base.compareTo(maximum) > 0) {
            throw new ArithmeticException("Base outside address space");
        }
        // Check the full result before converting to an address
        BigInteger result = base.add(entry.multiply(scale)).add(addend);
        if (result.signum() < 0 || result.compareTo(maximum) > 0) {
            throw new ArithmeticException("Calculated target outside address space");
        }
        return result;
    }

    public static long entryOffset(long index, long stride, long fieldOffset) {
        if (index < 0 || stride < 1 || fieldOffset < 0) {
            throw new IllegalArgumentException("Invalid entry layout");
        }
        // Reject overflow in either multiplication or addition
        return Math.addExact(Math.multiplyExact(index, stride), fieldOffset);
    }

    public static int index(BigInteger value, int count) {
        if (count < 1 || value.signum() < 0 || value.compareTo(BigInteger.valueOf(count)) >= 0) {
            throw new IllegalArgumentException("Dispatch index out of range");
        }
        return value.intValueExact();
    }
}
