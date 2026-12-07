// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.openssh;

import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.utils.Helpers;
import pro.javacard.ssh.utils.SSHWireFormat;

import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

// The "private key" file of a security key, as "ssh-keygen -t ed25519-sk" writes it (PROTOCOL.key).
// It holds no secret: the public key with its application, the flags the key asks for, and the
// key handle (credential ID) the authenticator needs to find the credential. Files encrypted with
// a passphrase are refused.
@SuppressWarnings("ArrayRecordComponent")
public record SecurityKeyFile(SSHPublicKey key, byte flags, byte[] handle, String comment) {
    // Flags of the key: the authenticator must ask for touch, or for PIN or biometrics
    public static final byte PRESENCE_REQUIRED = 0x01;
    public static final byte VERIFICATION_REQUIRED = 0x04;

    private static final byte[] MAGIC = "openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final String BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----";
    private static final String END = "-----END OPENSSH PRIVATE KEY-----";
    private static final int BLOCK = 8;

    public SecurityKeyFile {
        Objects.requireNonNull(comment);
        if (!(key.getContainer() instanceof SSHPublicKey.SSHFIDOPublicKey)) {
            throw new IllegalArgumentException("Not a security key: " + key.getSSHType());
        }
    }

    public byte[] application() {
        return ((SSHPublicKey.SSHFIDOPublicKey) key.getContainer()).appdata();
    }

    public boolean presenceRequired() {
        return (flags & PRESENCE_REQUIRED) != 0;
    }

    public boolean verificationRequired() {
        return (flags & VERIFICATION_REQUIRED) != 0;
    }

    public static SecurityKeyFile parse(String armored) {
        var text = armored.strip();
        if (!text.startsWith(BEGIN) || !text.endsWith(END)) {
            throw new IllegalArgumentException("Not an OpenSSH private key file");
        }
        var body = text.substring(BEGIN.length(), text.length() - END.length());
        try {
            var file = ByteBuffer.wrap(Base64.getMimeDecoder().decode(body));
            var magic = new byte[MAGIC.length];
            file.get(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new IllegalArgumentException("Not an OpenSSH private key file");
            }
            var cipher = SSHWireFormat.get_safe_string(file);
            SSHWireFormat.get_safe_string(file); // KDF name
            SSHWireFormat.get_bytes(file); // KDF options
            if (!"none".equals(cipher)) {
                throw new IllegalArgumentException("Key file is encrypted with a passphrase (%s), which is not supported".formatted(cipher));
            }
            if (SSHWireFormat.get_uint32(file) != 1) {
                throw new IllegalArgumentException("Key file must hold exactly one key");
            }
            var pub = SSHWireFormat.get_bytes(file);
            var priv = ByteBuffer.wrap(SSHWireFormat.get_bytes(file));
            if (priv.getInt() != priv.getInt()) {
                throw new IllegalArgumentException("Key file is damaged: check values differ");
            }
            // An unknown key type fails here
            var key = SSHPublicKey.PARSER.fromByteBuffer(priv);
            if (!(key.getContainer() instanceof SSHPublicKey.SSHFIDOPublicKey)) {
                throw new IllegalArgumentException("Not a security key: " + key.getSSHType());
            }
            if (!Arrays.equals(key.toBytes(), pub)) {
                throw new IllegalArgumentException("Key file is damaged: public and private parts differ");
            }
            var flags = priv.get();
            var handle = SSHWireFormat.get_bytes(priv);
            SSHWireFormat.get_bytes(priv); // reserved
            var comment = SSHWireFormat.get_string(priv);
            for (var i = 1; priv.hasRemaining(); i++) {
                if (priv.get() != (byte) i) {
                    throw new IllegalArgumentException("Key file is damaged: wrong padding");
                }
            }
            return new SecurityKeyFile(key, flags, handle, comment);
        } catch (BufferUnderflowException e) {
            throw new IllegalArgumentException("Key file is damaged: too short");
        }
    }

    public String toArmored() {
        try (var file = SSHWireFormat.create(); var priv = SSHWireFormat.create()) {
            var check = Integer.toUnsignedLong(ByteBuffer.wrap(Helpers.random(4)).getInt());
            priv.ssh_uint32(check);
            priv.ssh_uint32(check);
            priv.write(key.toBytes());
            priv.write(flags);
            priv.ssh_bytes(handle);
            priv.ssh_bytes(new byte[0]); // reserved
            priv.ssh_string(comment);
            var body = priv.bytes();
            for (var i = 1; (body.length + i - 1) % BLOCK != 0; i++) {
                priv.write(i);
            }

            file.write(MAGIC);
            file.ssh_string("none");
            file.ssh_string("none");
            file.ssh_bytes(new byte[0]);
            file.ssh_uint32(1);
            file.ssh_bytes(key.toBytes());
            file.ssh_bytes(priv.bytes());
            return SSHSIG.armor(BEGIN, file.bytes(), END);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    @Override
    public String toString() {
        return "SecurityKeyFile[%s %s flags=0x%02x]".formatted(key, comment, flags);
    }
}
