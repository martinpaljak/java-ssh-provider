// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.utils;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

public final class SSHWireFormat {
    public static final int MAX_MESSAGE_LENGTH = Short.MAX_VALUE * 8; // 256KB

    private SSHWireFormat() {
    }

    // Writes to memory, so nothing here throws IOException
    public static final class SSHWireOutputStream extends ByteArrayOutputStream {

        private SSHWireOutputStream() {
        }

        public void ssh_uint32(int i) {
            if (i < 0) {
                throw new IllegalArgumentException("must be positive: " + i);
            }
            ssh_uint32_bits(i);
        }

        public void ssh_uint32(long i) {
            if (i < 0 || i > 0xFFFFFFFFL) {
                throw new IllegalArgumentException("must be positive and fit in 32 bits: " + i);
            }
            ssh_uint32_bits((int) i);
        }

        private void ssh_uint32_bits(int i) {
            write(i >>> 24);
            write(i >>> 16);
            write(i >>> 8);
            write(i);
        }

        public void ssh_bytes(byte[] d) {
            ssh_uint32(d.length);
            writeBytes(d);
        }

        public void ssh_string(String s) {
            ssh_bytes(s.getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public void write(byte[] b) {
            writeBytes(b);
        }

        public byte[] bytes() {
            return toByteArray();
        }
    }

    public static SSHWireOutputStream create() {
        return new SSHWireOutputStream();
    }

    public static byte[] bytes(byte[] bytes) {
        var bin = SSHWireFormat.create();
        bin.ssh_bytes(bytes);
        return bin.bytes();
    }

    public static byte[] string(String s) {
        var bin = SSHWireFormat.create();
        bin.ssh_string(s);
        return bin.bytes();
    }

    public static String get_string(ByteBuffer buffer) {
        var str = get_bytes(buffer);
        return new String(str, StandardCharsets.UTF_8);
    }

    // Meant for "relatively short" ASCII strings that could be logged
    // This means type identifiers mostly.
    public static String get_safe_string(ByteBuffer buffer) {
        var bytes = get_bytes(buffer);
        if (bytes.length > 256) {
            throw new IllegalArgumentException("String too long: " + bytes.length);
        }
        for (var b : bytes) {
            if (b < 32 || b > 126) {
                throw new IllegalArgumentException("Invalid character in string: " + Integer.toHexString(b));
            }
        }
        return new String(bytes, StandardCharsets.US_ASCII);
    }

    // Short input is malformed input: IllegalArgumentException
    private static void need(ByteBuffer buffer, int len) {
        if (buffer.remaining() < len) {
            throw new IllegalArgumentException("Truncated: need %d bytes, have %d".formatted(len, buffer.remaining()));
        }
    }

    public static byte get_byte(ByteBuffer buffer) {
        need(buffer, 1);
        return buffer.get();
    }

    // All 32 bits, as is
    public static int get_int32(ByteBuffer buffer) {
        need(buffer, 4);
        return buffer.getInt();
    }

    // All 64 bits, as is
    public static long get_int64(ByteBuffer buffer) {
        need(buffer, 8);
        return buffer.getLong();
    }

    // Exactly len bytes, without a length prefix
    public static byte[] get_fixed(ByteBuffer buffer, int len) {
        need(buffer, len);
        var bytes = new byte[len];
        buffer.get(bytes);
        return bytes;
    }

    public static int get_uint32(ByteBuffer buffer) {
        var i = get_int32(buffer);
        if (i < 0) {
            throw new IllegalArgumentException("i must be positive");
        }
        return i;
    }

    public static byte[] get_bytes(ByteBuffer buffer) {
        var len = get_int32(buffer);
        if (len < 0 || len > MAX_MESSAGE_LENGTH) {
            throw new IllegalArgumentException("Invalid length: for chunk " + len);
        }
        return get_fixed(buffer, len);
    }

    public static boolean get_boolean(ByteBuffer buffer) {
        // RFC 4251 section 5: Boolean value
        // All non-zero values MUST be interpreted as TRUE; however,
        // applications MUST NOT store values other than 0 and 1.
        return get_byte(buffer) != 0;
    }
}
