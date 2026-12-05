// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.tests;

import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.ssh.SSHIdentity;
import pro.javacard.ssh.SSHSignature;
import pro.javacard.ssh.SSHSigner;
import pro.javacard.ssh.openssh.SSHSIG;
import pro.javacard.ssh.testing.TestUtils;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.Security;
import java.security.SignatureException;

public class SSHSIGTests {

    private static final String NS = "file";

    private static SSHSIG sign(KeyPair kp, String namespace, SSHSIG.Hash hash, byte[] message) throws Exception {
        return SSHSIG.sign(SSHSigner.softsign(kp), namespace, hash, message).get();
    }

    @Test
    public void testSignVerifyRoundTrip() throws Exception {
        // Core must work with the JDK providers alone
        Assert.assertNull(Security.getProvider("SSH"));

        var message = "Hello SSHSIG".getBytes(StandardCharsets.UTF_8);
        for (var algo : new String[]{"Ed25519", "Ed448", "secp256r1", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
            var kp = TestUtils.makeKeyPair(algo);
            var signer = SSHSigner.softsign(kp);
            for (var hash : SSHSIG.Hash.values()) {
                var sig = SSHSIG.sign(signer, NS, hash, message).get();
                Assert.assertEquals(sig.hash_algorithm(), hash);
                Assert.assertEquals(sig.namespace(), NS);

                var parsed = SSHSIG.from(sig.toArmored());
                Assert.assertEquals(parsed.toBytes(), sig.toBytes());
                Assert.assertEquals(parsed.verify(NS, hash, message), signer.identity());
                // A caller that accepts whatever the signature says
                Assert.assertEquals(parsed.verify(parsed.namespace(), parsed.hash_algorithm(), message), signer.identity());
                Assert.expectThrows(SignatureException.class, () -> parsed.verify("other", hash, message));
                Assert.expectThrows(SignatureException.class, () -> parsed.verify(NS, hash, new byte[1]));
            }
        }
    }

    @Test
    public void testStreaming() throws Exception {
        var kp = TestUtils.makeKeyPair("Ed25519");
        var signer = SSHSigner.softsign(kp);
        // More than one read buffer
        var message = TestUtils.randomBytes(65537);
        var streamed = SSHSIG.sign(signer, NS, SSHSIG.Hash.SHA256, new ByteArrayInputStream(message)).get();
        Assert.assertEquals(streamed.toBytes(), sign(kp, NS, SSHSIG.Hash.SHA256, message).toBytes());
        Assert.assertEquals(streamed.verify(NS, SSHSIG.Hash.SHA256, new ByteArrayInputStream(message)), signer.identity());
    }

    // "ssh-keygen -Y sign" output from the OpenSSH test suite
    @Test
    public void testOpenSSHTestData() throws Exception {
        var payload = TestUtils.resource("/openssh-testdata/signed-data").readAllBytes();
        var namespace = TestUtils.resourceString("/openssh-testdata/namespace").trim();
        var count = 0;
        try (var sigfiles = Files.newDirectoryStream(Paths.get(getClass().getResource("/openssh-testdata").toURI()), "*.sig")) {
            for (var sigfile : sigfiles) {
                // ssh-dss is not supported
                if ("dsa.sig".equals(sigfile.getFileName().toString())) {
                    continue;
                }
                var pubkey = SSHIdentity.from(Path.of(sigfile.toString().replaceFirst("\\.\\w+$", ".pub")));
                var sig = SSHSIG.from(sigfile);
                Assert.assertEquals(sig.verify(namespace, SSHSIG.Hash.SHA512, payload).getKey(), pubkey.getKey(), sigfile.toString());
                count++;
            }
        }
        Assert.assertEquals(count, 6);
    }

    @Test
    public void testMLDSA() throws Exception {
        var message = "gossher ml-dsa test vector\n".getBytes(StandardCharsets.UTF_8);
        for (var name : new String[]{"mldsa44", "mldsa65", "mldsa87"}) {
            var line = TestUtils.resourceString("/mldsa/" + name + ".pub").trim();
            var pubkey = SSHIdentity.from(line);
            Assert.assertEquals(pubkey.real().asString(), line.substring(0, line.lastIndexOf(' ')), name);

            var sig = SSHSIG.from(TestUtils.resourceString("/mldsa/" + name + ".sig"));
            Assert.assertEquals(SSHSIG.from(sig.toArmored()).toBytes(), sig.toBytes(), name);
            Assert.assertEquals(sig.verify(NS, sig.hash_algorithm(), message).getKey(), pubkey.getKey(), name);
            Assert.expectThrows(SignatureException.class, () -> sig.verify(NS, sig.hash_algorithm(), new byte[1]));
            Assert.expectThrows(SignatureException.class, () -> sig.verify("git", sig.hash_algorithm(), message));
        }
    }
}
