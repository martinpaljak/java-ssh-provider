// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.utils;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.spec.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.logging.Logger;

public final class Helpers {

    private Helpers() {
    }

    public static byte[] sha256(byte[] data) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] random(int length) {
        try {
            var bytes = new byte[length];
            SecureRandom.getInstanceStrong().nextBytes(bytes);
            return bytes;
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    public static String dump_next(ByteBuffer buffer, int n) {
        buffer.mark();
        if (buffer.position() + n > buffer.limit()) {
            n = buffer.limit() - buffer.position();
        }
        var d = new byte[n];
        buffer.get(d);
        buffer.reset();
        return "Next %d bytes: %s".formatted(n, toHex(d));
    }

    // BouncyCastle is optional: it is asked only for what the installed providers do not have
    private static final class Fallback {
        static final Provider PROVIDER = new BouncyCastleProvider();
    }

    private static Provider fallback(String algorithm) throws NoSuchAlgorithmException {
        try {
            return Fallback.PROVIDER;
        } catch (LinkageError e) {
            throw new NoSuchAlgorithmException("%s needs a newer Java or BouncyCastle on the class path".formatted(algorithm), e);
        }
    }

    // DER TLV of the given tag over the concatenated content
    public static byte[] der(int tag, byte[]... content) {
        var value = concatenate(content);
        var len = value.length;
        if (len > 0xFFFF) {
            throw new IllegalArgumentException("Too long for DER here: " + len);
        }
        var head = len < 0x80 ? new byte[]{(byte) tag, (byte) len}
                : len < 0x100 ? new byte[]{(byte) tag, (byte) 0x81, (byte) len}
                : new byte[]{(byte) tag, (byte) 0x82, (byte) (len >> 8), (byte) len};
        return concatenate(head, value);
    }

    public static KeyFactory keyFactory(String algorithm) throws NoSuchAlgorithmException {
        try {
            return KeyFactory.getInstance(algorithm);
        } catch (NoSuchAlgorithmException e) {
            return KeyFactory.getInstance(algorithm, fallback(algorithm));
        }
    }

    public static Signature signature(String algorithm, Key key) throws NoSuchAlgorithmException, InvalidKeyException {
        try {
            return init(Signature.getInstance(algorithm), key);
        } catch (NoSuchAlgorithmException e) {
            return init(Signature.getInstance(algorithm, fallback(algorithm)), key);
        } catch (InvalidKeyException e) {
            // The key may be of the fallback provider. Without it, the first error stands.
            final Provider provider;
            try {
                provider = fallback(algorithm);
            } catch (NoSuchAlgorithmException none) {
                throw e;
            }
            return init(Signature.getInstance(algorithm, provider), key);
        }
    }

    private static Signature init(Signature sig, Key key) throws InvalidKeyException {
        switch (key) {
            case PrivateKey priv -> sig.initSign(priv);
            case PublicKey pub -> sig.initVerify(pub);
            default -> throw new InvalidKeyException("Not a public or private key: " + key.getClass().getName());
        }
        return sig;
    }

    // BEGIN line, base64 of data in lines of 64 characters as in PEM (RFC 7468), END line; each line ends with \n
    public static String armor(String begin, byte[] data, String end) {
        return String.join("\n", begin, Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(data), end) + "\n";
    }

    // Parses the lines of a file like known_hosts. Empty lines and lines that start with # are comments.
    // A line that does not parse is skipped.
    public static <T> List<T> parseLines(List<String> lines, Function<String, T> parser, Logger log) {
        var parsed = new ArrayList<T>();
        for (var line : lines) {
            if (line.isBlank() || line.trim().startsWith("#")) {
                continue;
            }
            try {
                parsed.add(parser.apply(line));
            } catch (IllegalArgumentException e) {
                log.warning("Skipping line: " + e.getMessage());
            }
        }
        return List.copyOf(parsed);
    }

    public static byte[] reverse(byte[] d) {
        var r = new byte[d.length];
        for (var i = 0; i < d.length; i++) {
            r[i] = d[d.length - 1 - i];
        }
        return r;
    }

    public static <K, V> K reverse(Map<K, V> map, V value) {
        return map.entrySet().stream().filter(e -> e.getValue().equals(value)).map(Map.Entry::getKey).findFirst().orElseThrow(() -> new IllegalArgumentException("No mapping for " + value));
    }

    public static ECParameterSpec getCurveParams(String stdName) {
        // Get the named parameters using standard AlgorithmParameters
        AlgorithmParameters params;
        try {
            params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec(stdName));
            return params.getParameterSpec(ECParameterSpec.class);
        } catch (NoSuchAlgorithmException | InvalidParameterSpecException e) {
            throw new RuntimeException("Error getting curve parameters: " + e.getMessage());
        }
    }

    public static byte[] concatenate(byte[]... args) {
        int length = 0, pos = 0;
        for (var arg : args) {
            length += arg.length;
        }
        var result = new byte[length];
        for (var arg : args) {
            System.arraycopy(arg, 0, result, pos, arg.length);
            pos += arg.length;
        }
        return result;
    }

    // Right-align byte array to the specified size, padding with 0 from left if needed,
    // taking only rightmost bytes if more than len present
    public static byte[] leftpad(byte[] bytes, int len) {
        var nv = new byte[len];
        if (bytes.length < len) {
            System.arraycopy(bytes, 0, nv, len - bytes.length, bytes.length);
        } else {
            System.arraycopy(bytes, bytes.length - len, nv, 0, len);
        }
        return nv;
    }

    // ESP padding (RFC 4303), also used in OpenSSH private key files: bytes 1, 2, 3, ... up to a whole block
    public static byte[] pad_esp(byte[] data, int block) {
        var padded = Arrays.copyOf(data, data.length + Math.floorMod(-data.length, block));
        for (var i = data.length; i < padded.length; i++) {
            padded[i] = (byte) (i - data.length + 1);
        }
        return padded;
    }

    // Removes the last n bytes when they are the padding 1, 2, ... n
    public static byte[] unpad_esp(byte[] data, int block) {
        if (data.length % block != 0) {
            throw new IllegalArgumentException("Length is not a multiple of " + block);
        }
        var n = data.length == 0 ? 0 : data[data.length - 1] & 0xFF;
        if (n < 1 || n >= block) {
            return data;
        }
        var content = Arrays.copyOf(data, data.length - n);
        return Arrays.equals(pad_esp(content, block), data) ? content : data;
    }

    public static String toHex(ByteBuffer buffer) {
        var d = new byte[buffer.limit()];
        buffer.get(0, d);
        return toHex(d);
    }

    // Remove leading 0x00 byte from a positive bignum
    // Assumes the bignum length must be even number of bytes
    public static byte[] positive(byte[] bytes) {
        if (bytes[0] == 0 && bytes.length % 2 == 1) {
            return Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return bytes;
    }

    public static String base64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    public static byte[] base64(String s) {
        return Base64.getDecoder().decode(s);
    }

    public static String base64url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    public static String toHex(byte[] data) {
        return HexFormat.of().formatHex(data);
    }

    public static byte[] fromHex(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    public static byte[] der2rs(byte[] der, int componentLen) {
        ByteBuffer buffer = ByteBuffer.wrap(der);
        if (SSHWireFormat.get_byte(buffer) != 0x30) {
            throw new IllegalArgumentException("Expected SEQUENCE tag");
        }
        var len = get_der_len(buffer);
        if (len != buffer.remaining()) {
            throw new IllegalArgumentException("Length mismatch");
        }
        byte[] r = get_der_bigint(buffer);
        byte[] s = get_der_bigint(buffer);
        if (buffer.hasRemaining()) {
            throw new IllegalArgumentException("Trailing bytes after r and s");
        }
        if (r.length > componentLen || s.length > componentLen) {
            throw new IllegalArgumentException("r or s is longer than %d bytes".formatted(componentLen));
        }
        return concatenate(leftpad(r, componentLen), leftpad(s, componentLen));
    }

    private static int get_der_len(ByteBuffer buffer) {
        var b1 = SSHWireFormat.get_byte(buffer) & 0xFF;

        // Short form
        if ((b1 & 0x80) == 0) {
            return b1;
        }

        // Long form of one or two bytes (0x81, 0x82)
        var len = switch (b1) {
            case 0x81 -> SSHWireFormat.get_byte(buffer) & 0xFF;
            case 0x82 -> (SSHWireFormat.get_byte(buffer) & 0xFF) << 8 | (SSHWireFormat.get_byte(buffer) & 0xFF);
            default -> throw new IllegalArgumentException("Only one and two byte long form DER length supported");
        };
        if (len < (b1 == 0x81 ? 0x80 : 0x100)) {
            throw new IllegalArgumentException("DER length is not in the shortest form");
        }
        return len;
    }

    // The DER of the AlgorithmIdentifier of an encoded key:
    // the first element of SubjectPublicKeyInfo (X.509), the one after the version in PrivateKeyInfo (PKCS#8)
    public static byte[] der_algorithm(Key key) {
        var encoded = key.getEncoded();
        var pkcs8 = "PKCS#8".equals(key.getFormat());
        if (encoded == null || !(pkcs8 || "X.509".equals(key.getFormat()))) {
            throw new IllegalArgumentException("Key has no X.509 or PKCS#8 encoding: " + key.getClass().getName());
        }
        var buffer = ByteBuffer.wrap(encoded);
        if (SSHWireFormat.get_byte(buffer) != 0x30) {
            throw new IllegalArgumentException("Expected SEQUENCE tag");
        }
        get_der_len(buffer);
        if (pkcs8) {
            if (SSHWireFormat.get_byte(buffer) != 0x02) {
                throw new IllegalArgumentException("Expected INTEGER tag");
            }
            SSHWireFormat.get_fixed(buffer, get_der_len(buffer));
        }
        var start = buffer.position();
        if (SSHWireFormat.get_byte(buffer) != 0x30) {
            throw new IllegalArgumentException("Expected SEQUENCE tag");
        }
        SSHWireFormat.get_fixed(buffer, get_der_len(buffer));
        return Arrays.copyOfRange(encoded, start, buffer.position());
    }

    private static byte[] get_der_bigint(ByteBuffer buffer) {
        if (SSHWireFormat.get_byte(buffer) != 0x02) {
            throw new IllegalArgumentException("Expected INTEGER tag");
        }
        var length = get_der_len(buffer);
        byte[] value = SSHWireFormat.get_fixed(buffer, length);

        // Remove padding zero byte if present
        if (length > 1 && value[0] == 0x00 && (value[1] & 0x80) != 0) {
            return Arrays.copyOfRange(value, 1, value.length);
        }
        return value;
    }

    private static byte[] with_der_len(byte[] data) {
        var length = data.length;
        if (length < 128) {
            return concatenate(new byte[]{(byte) length}, data);
        } else if (length <= 255) {
            return concatenate(new byte[]{(byte) 0x81, (byte) length}, data);
        } else {
            throw new IllegalArgumentException("Length too large for single-byte encoding");
        }
    }

    public static byte[] rs2der(byte[] r, byte[] s) {
        var br = new BigInteger(1, r);
        var bs = new BigInteger(1, s);

        byte[] dr = with_der_len(br.toByteArray());
        byte[] ds = with_der_len(bs.toByteArray());

        return concatenate(new byte[]{0x30}, with_der_len(concatenate(concatenate(new byte[]{0x02}, dr), concatenate(new byte[]{0x02}, ds))));
    }
}
