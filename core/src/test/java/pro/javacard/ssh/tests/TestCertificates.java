// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.tests;

import org.slf4j.bridge.SLF4JBridgeHandler;
import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.ssh.SSHCertificate;
import pro.javacard.ssh.SSHIdentity;
import pro.javacard.ssh.SSHIdentityWithComment;
import pro.javacard.ssh.SSHOpaqueIdentity;
import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.SSHSigner;
import pro.javacard.ssh.SSHUnknownTypeException;
import pro.javacard.ssh.dtbs.CertificatePayload;
import pro.javacard.ssh.dtbs.CertificatePayloadBuilder;
import pro.javacard.ssh.testing.TestUtils;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

public class TestCertificates {

    static {
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "trace");
        SLF4JBridgeHandler.removeHandlersForRootLogger();
        SLF4JBridgeHandler.install();
    }

    //@Ignore
    @Test
    public void testGenerateAndSign() throws Exception {
        var ca = TestUtils.makeKeyPair("secp256r1");
        var client = TestUtils.makeKeyPair("Ed25519");

        var capub = SSHPublicKey.fromJavaKey(ca.getPublic());
        var fidoca = capub.toFIDO("example.com");
        var builder = new CertificatePayloadBuilder()
                .publicKey(SSHPublicKey.fromJavaKey(client.getPublic()))
                .serial(BigInteger.ONE)
                .certType(SSHCertificate.Type.USER)
                .id("Good Client")
                .principals(List.of("client"))
                .after(Instant.now())
                .before(Instant.now().plusSeconds(3600))
                .options(Map.of("force-command", "echo 'Hello, world!'".getBytes()));

        for (var i = 0; i < 30; i++) {
            builder.addExtension("extension-%02d@example.com".formatted(i), new byte[0]);
        }
        var payload = builder.build(fidoca);
        var reparsed = CertificatePayload.PARSER.fromBytes(payload.dtbs());
        Assert.assertEquals(payload, reparsed);
        Assert.assertEquals(reparsed.extensions().size(), 30);
        //var certfu = builder.sign(SSHSigner.softsign_webauthn(ca, "https://example.com", 0, 0));
        var certfu = builder.sign(SSHSigner.softsign_fido(ca, "example.com".getBytes(StandardCharsets.US_ASCII), 0x05, 0));
        //var certfu = builder.sign(SSHSigner.softsign(ca));
        var cert = certfu.get();
        cert.verify(fidoca);
        Assert.assertTrue(cert.valid(Clock.fixed(payload.notBefore(), ZoneOffset.UTC)));
        Assert.assertFalse(cert.valid(Clock.fixed(payload.notAfter(), ZoneOffset.UTC)));
        Assert.expectThrows(IllegalArgumentException.class, () -> new CertificatePayloadBuilder().serial(BigInteger.TWO.pow(64)));
        //Assert.assertThrows(SignatureException.class, () -> cert.verify(fidoca));

        var pqca = TestUtils.makeKeyPair("ML-DSA-65");
        var pqpub = SSHPublicKey.fromJavaKey(pqca.getPublic());
        var pqcert = builder.publicKey(pqpub).sign(SSHSigner.softsign(pqca)).get();
        pqcert.verify(pqpub);
        Assert.assertEquals(pqcert.getPublicKey(), pqpub);
        Assert.assertTrue(pqcert.asString().startsWith("ssh-mldsa-65-cert-v01@golang.org "), pqcert.asString());
        Assert.assertEquals(SSHIdentity.from(pqcert.asString()), pqcert);
        System.out.println(payload);
        System.out.println(cert.asString());

        for (var i = 30; i <= CertificatePayload.MAX_ENTRIES; i++) {
            builder.addExtension("extension-%02d@example.com".formatted(i), new byte[0]);
        }
        Assert.expectThrows(IllegalArgumentException.class, () -> CertificatePayload.PARSER.fromBytes(builder.build(fidoca).dtbs()));
    }

    // Unknown types, also inside a certificate, stay as they are and have no key
    @Test
    public void testOpaque() throws Exception {
        for (var name : List.of("/openssh-testdata/dsa.pub", "/opaque/ed25519_ca_ed448-cert.pub")) {
            var line = TestUtils.resourceString(name).trim();
            var entry = SSHIdentityWithComment.fromString(line);
            var identity = entry.identity();
            Assert.assertTrue(identity instanceof SSHOpaqueIdentity, name);
            Assert.assertEquals(entry.asString(), line);
            Assert.assertEquals(SSHIdentity.from(identity.toBytes()), identity);
            Assert.assertThrows(SSHUnknownTypeException.class, identity::getKey);
        }
    }
}
