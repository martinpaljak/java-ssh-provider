// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.tests;

import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.SSHSignature;
import pro.javacard.ssh.SSHSigner;
import pro.javacard.ssh.openssh.SSHSIG;
import pro.javacard.ssh.testing.TestUtils;
import pro.javacard.ssh.utils.Helpers;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.util.function.Function;

public class AuthenticatorSignerTests {
    private static final byte[] APP = "ssh:".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MESSAGE = "Hello, World!".getBytes(StandardCharsets.UTF_8);
    // {"hmac-secret": true} is not what an assertion carries, but it is well-formed CBOR
    private static final byte[] EXTENSIONS = Helpers.fromHex("a16b686d61632d736563726574f5");


    // An authenticator in software, which signs what a real one signs
    private static Function<byte[], SSHSigner.Assertion> authenticator(KeyPair kp, SSHPublicKey identity, int flags, byte[] extensions) {
        return hash -> {
            try {
                var sig = Helpers.signature(SSHSignature.SigConf.fromSSH(identity.getSSHType()).javasig, kp.getPrivate());
                // As getAssertion returns it
                var authdata = SSHSignature.authdata(APP, flags, 7, extensions);
                sig.update(authdata);
                sig.update(hash);
                return SSHSigner.Assertion.fromAuthenticatorData(authdata, sig.sign());
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        };
    }

    @Test
    public void testAuthenticatorSigners() throws Exception {
        for (var algo : new String[]{"secp256r1", "secp384r1", "Ed25519", "ML-DSA-44"}) {
            var kp = TestUtils.makeKeyPair(algo);
            var identity = SSHPublicKey.fromJavaKey(kp.getPublic()).toFIDO(APP);

            var plain = SSHSIG.sign(SSHSigner.fido(identity, authenticator(kp, identity, 0x05, new byte[0])), "file", SSHSIG.Hash.SHA512, MESSAGE).get();
            Assert.assertEquals(plain.signature().type(), identity.getSSHType());
            Assert.assertEquals(SSHSIG.from(plain.toArmored()).verify("file", SSHSIG.Hash.SHA512, MESSAGE), identity, algo);

            // The origin is free: the key decides the RP ID
            var web = SSHSIG.sign(SSHSigner.webauthn(identity, "https://example.com", authenticator(kp, identity, 0x05, new byte[0])), "file", SSHSIG.Hash.SHA512, MESSAGE).get();
            Assert.assertEquals(web.signature().type(), "webauthn-" + identity.getSSHType());
            Assert.assertEquals(SSHSIG.from(web.toArmored()).verify("file", SSHSIG.Hash.SHA512, MESSAGE), identity, algo);

            // Extensions are signed data: only the webauthn form has a place for them
            var extended = authenticator(kp, identity, 0x85, EXTENSIONS);
            Assert.expectThrows(IllegalStateException.class, () -> SSHSigner.fido(identity, extended).sign(MESSAGE));
            var ext = SSHSIG.sign(SSHSigner.webauthn(identity, "https://example.com", extended), "file", SSHSIG.Hash.SHA512, MESSAGE).get();
            Assert.assertEquals(SSHSIG.from(ext.toArmored()).verify("file", SSHSIG.Hash.SHA512, MESSAGE), identity, algo);

            // A plain signature has no flags to judge: it is not a signature of the security key
            var bare = SSHSigner.softsign(kp).sign(MESSAGE).get();
            Assert.expectThrows(InvalidKeyException.class, () -> bare.verify(MESSAGE, identity));
        }
    }
}
