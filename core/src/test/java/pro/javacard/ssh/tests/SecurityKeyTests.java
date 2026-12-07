// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.tests;

import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.openssh.SecurityKeyFile;
import pro.javacard.ssh.testing.TestUtils;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class SecurityKeyTests {
    private static final byte[] APP = "ssh:".getBytes(StandardCharsets.US_ASCII);

    @Test
    public void testKeyFile() throws Exception {
        var handle = TestUtils.randomBytes(64);
        for (var algo : new String[]{"secp256r1", "Ed25519", "ML-DSA-65"}) {
            var key = SSHPublicKey.fromJavaKey(TestUtils.makeKeyPair(algo).getPublic()).toFIDO(APP);
            var parsed = SecurityKeyFile.parse(new SecurityKeyFile(key, (byte) 0x05, handle, "martin@example.com").toArmored());
            Assert.assertEquals(parsed.key(), key, algo);
            Assert.assertEquals(parsed.application(), APP);
            Assert.assertTrue(parsed.verificationRequired());
            Assert.assertEquals(parsed.handle(), handle);
            Assert.assertEquals(parsed.comment(), "martin@example.com");
        }
        // Not a security key
        Assert.expectThrows(IllegalArgumentException.class, () -> new SecurityKeyFile(SSHPublicKey.fromJavaKey(TestUtils.makeKeyPair("Ed25519").getPublic()), (byte) 1, handle, ""));
    }

    // Key files of the OpenSSH test suite
    @Test
    public void testOpenSSHKeyFile() throws Exception {
        for (var name : new String[]{"ed25519_sk1", "ecdsa_sk1"}) {
            var file = SecurityKeyFile.parse(TestUtils.resourceString("/openssh-testdata/sk/" + name));
            var pub = TestUtils.resourceString("/openssh-testdata/sk/" + name + ".pub").trim().split(" ", 3);
            Assert.assertEquals(file.key().getSSHType(), pub[0]);
            Assert.assertEquals(Base64.getEncoder().encodeToString(file.key().toBytes()), pub[1]);
            Assert.assertEquals(file.comment(), pub[2]);
            Assert.assertEquals(file.application(), APP);
            Assert.assertTrue(file.handle().length > 0);
            Assert.assertEquals(SecurityKeyFile.parse(file.toArmored()).handle(), file.handle());
        }
        // The same key with a passphrase
        var pw = TestUtils.resourceString("/openssh-testdata/sk/ed25519_sk1_pw");
        Assert.expectThrows(IllegalArgumentException.class, () -> SecurityKeyFile.parse(pw));
    }
}
