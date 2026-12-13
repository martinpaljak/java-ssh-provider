// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

import pro.javacard.ssh.utils.Helpers;
import pro.javacard.ssh.utils.SSHWireFormat;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.logging.Level;
import java.util.logging.Logger;

public sealed interface SSHIdentity permits SSHCertificate, SSHOpaqueIdentity, SSHPublicKey, SSHX509Certificate {
    Logger log = Logger.getLogger(SSHIdentity.class.getName());

    // Parses a SSHPublicKey or SSHCertificate _without_ the comment.
    // An unknown type, also of the CA key or signature of a certificate, gives a SSHOpaqueIdentity that holds the rest of the buffer.
    static SSHIdentity fromByteBuffer(ByteBuffer buffer) throws IllegalArgumentException {
        // Peek the type
        buffer.mark();
        var type = SSHWireFormat.get_safe_string(buffer);
        buffer.reset();
        log.log(Level.FINE, "loading identity: %s".formatted(type));

        if (KeyConf.cert.containsKey(type)) {
            final SSHCertificate cert;
            try {
                cert = SSHCertificate.PARSER.fromByteBuffer(buffer);
            } catch (SSHUnknownTypeException e) {
                // Unknown CA key or signature type
                log.warning("%s in %s, treating as opaque".formatted(e.getMessage(), type));
                buffer.reset();
                return SSHOpaqueIdentity.fromBuffer(type, buffer);
            }
            try {
                // Verify signature
                if (!cert.getSignature().verify(cert.dtbs(), cert.getSignatureKey(), SSHCertificate.CA_POLICY)) {
                    log.severe("Certificate signature verification failed");
                    // NOTE: might want to create a custom exception
                    throw new IllegalArgumentException("Certificate signature verification failed");
                }
                return cert;
            } catch (GeneralSecurityException e) {
                log.severe("Certificate signature verification errored: %s".formatted(e.getMessage()));
                throw new IllegalArgumentException("Certificate signature verification errored");
            }
        } else if (SSHX509Certificate.x509cert2ssheky.containsKey(type)) {
            return SSHX509Certificate.PARSER.fromByteBuffer(buffer);
        } else if (KeyConf.sshtype.containsKey(type)) {
            return SSHPublicKey.PARSER.fromByteBuffer(buffer);
        } else {
            log.warning("Unknown SSH key type: " + type + ", treating as opaque");
            return SSHOpaqueIdentity.fromBuffer(type, buffer);
        }
    }

    // Parses "type base64 [comment]" and drops the comment
    static SSHIdentity fromString(String line) throws IllegalArgumentException {
        return SSHIdentityWithComment.fromString(line).identity();
    }

    static SSHIdentity from(Object o) {
        return switch (o) {
            case SSHIdentity identity -> identity;
            case PublicKey pub -> SSHPublicKey.fromJavaKey(pub);
            case X509Certificate x509 -> SSHX509Certificate.fromJava(x509);
            case String string -> SSHIdentity.fromString(string);
            case byte[] blob -> SSHIdentity.fromByteBuffer(ByteBuffer.wrap(blob));
            case InputStream in -> {
                try {
                    yield SSHIdentity.fromString(new String(in.readAllBytes(), StandardCharsets.UTF_8));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
            case Path path -> {
                try {
                    yield SSHIdentity.fromString(Files.readString(path));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
            default -> throw new IllegalArgumentException("Invalid object: " + o);
        };
    }

    // Returns the type of the identity (key or cert type)
    String getSSHType();

    // Returns the SHA-256 hash of the contained entity
    byte[] getHash();

    // Converts the identity to a byte array, without comment
    byte[] toBytes();

    default String asString() {
        return getSSHType() + " " + Helpers.base64(toBytes());
    }

    // The key itself or the key of the certificate. Throws SSHUnknownTypeException for an opaque identity.
    // NOTE: we leave getPublicKey() for SSHCertificate for it to be able to subclass Certificate
    SSHPublicKey getKey();

    default String getFingerprint() {
        return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(getHash());
    }

    // The fingerprint that OpenSSH shows: of the key, also for a certificate. For an unknown type, of all its bytes.
    default String getKeyFingerprint() {
        return getKey().getFingerprint();
    }

    default SSHIdentityWithComment withComment(String comment) {
        return new SSHIdentityWithComment(this, comment);
    }
}
