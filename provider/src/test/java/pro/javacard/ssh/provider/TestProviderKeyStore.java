// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.provider;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.bridge.SLF4JBridgeHandler;
import org.testng.Assert;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Ignore;
import org.testng.annotations.Test;
import pro.javacard.ssh.SSHCertificate;
import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.SSHSignature;
import pro.javacard.ssh.SSHSigner;
import pro.javacard.ssh.dtbs.CertificatePayloadBuilder;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static pro.javacard.ssh.testing.TestUtils.makeKeyPair;

public class TestProviderKeyStore {
    static {
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "debug");
        SLF4JBridgeHandler.removeHandlersForRootLogger();
        SLF4JBridgeHandler.install();
    }

    private static final Logger log = LoggerFactory.getLogger(TestProviderKeyStore.class);

    private static final SSHSigner p256 = SSHSigner.softsign(makeKeyPair("secp256r1"));
    private TestAgent agent;

    @BeforeClass
    public void startAgent() throws Exception {
        var signers = new ArrayList<SSHSigner>(List.of(p256, SSHSigner.softsign(makeKeyPair("RSA"))));
        for (var algo : List.of("secp256r1", "secp384r1", "secp521r1", "Ed25519", "Ed448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) {
            signers.add(SSHSigner.softsign(makeKeyPair(algo)));
            signers.add(SSHSigner.softsign_webauthn(makeKeyPair(algo), "https://example.com", 5, 42));
            signers.add(SSHSigner.softsign_fido(makeKeyPair(algo), "ssh:".getBytes(StandardCharsets.UTF_8), 5, 42));
        }
        var cert = new CertificatePayloadBuilder()
                .publicKey(p256.identity().getKey())
                .certType(SSHCertificate.Type.USER)
                .id("test")
                .sign(signers.get(1)).get();
        signers.add(SSHSigner.signer(cert, data -> p256.sign(data).join()));
        agent = new TestAgent(signers);
        System.setProperty(SSHKeyStoreSpi.SOCKET_PROPERTY, agent.socket.toString());
    }

    @AfterClass
    public void stopAgent() throws Exception {
        System.clearProperty(SSHKeyStoreSpi.SOCKET_PROPERTY);
        agent.close();
    }

    @Test
    public void testKeyStore() throws Exception {
        var p = new SSHProvider();
        Assert.assertEquals(p.getName(), "SSHProvider");
        Assert.assertEquals(p.getVersionStr(), "1.0");
        Assert.assertEquals(p.getInfo(), "SSH Provider");

        var position = Security.addProvider(p);
        log.info("Added SSHProvider to: {}", position);
        var ks = KeyStore.getInstance("SSH");
        Assert.assertEquals(ks.getType(), "SSH");

        ks.load(null, "test".toCharArray());

        log.info("Keystore size: {}", ks.size());

        var aliases = Map.of(p256.identity().asString(), p256.identity().getFingerprint());

        var payload = "Hello, world!".getBytes(StandardCharsets.UTF_8);
        Assert.assertNull(ks.getEntry("nonexistent", null));

        for (var kse : aliases.entrySet()) {
            var alias = kse.getValue();
            var entry = ks.getEntry(alias, null);
            if (entry instanceof SSHProvider.KeyPairEntry keypair) {
                // Check that the key is also present
                var key = (PrivateKey) ks.getKey(alias, null);
                Assert.assertNotNull(key);

                // Check that full fetch also works
                var key2 = (PrivateKey) ks.getKey(kse.getKey(), null);
                Assert.assertNotNull(key2);

                // test native sign
                var s = Signature.getInstance("SHA256withECDSA", p);
                s.initSign(key);
                s.update(payload);
                var result = s.sign();

                var verify = Signature.getInstance("SHA256withECDSA");
                // XXX: this should not trigger.
                Assert.assertNotEquals(verify.getProvider().getName(), SSHProvider.NAME, "unexpected provider for native verification");
                verify.initVerify(((SSHPublicKey) keypair.publicKey()).getJavaKey());
                verify.update(payload);
                Assert.assertTrue(verify.verify(result), "Native verification failed");

                // test ssh sign
                s = Signature.getInstance("ecdsa-sha2-nistp256", p);
                Assert.assertEquals(s.getProvider().getName(), SSHProvider.NAME);

                s.initSign(key);
                s.update(payload);
                var result2 = s.sign();

                // Verify via provider
                verify = Signature.getInstance("ecdsa-sha2-nistp256");
                verify.initVerify(keypair.publicKey());
                verify.update(payload);
                Assert.assertTrue(verify.verify(result2), "Provider SSH verification failed");
            } else {
                Assert.fail("Invalid entry type: " + entry.getClass().getSimpleName());
            }
        }
    }

    @Test
    public void testKeyStoreEntries() throws Exception {
        Security.addProvider(new SSHProvider());
        var ks = KeyStore.getInstance("SSH");
        Assert.assertEquals(ks.getType(), "SSH");

        ks.load(null, "test".toCharArray());

        log.info("Keystore size: {}", ks.size());

        var entries = new HashMap<String, KeyStore.Entry>();

        for (String alias : Collections.list(ks.aliases())) {
            var entry = ks.getEntry(alias, null);
            log.info("{}: {}", alias, entry);
            entries.put(alias, entry);
        }

        for (var e : entries.entrySet()) {
            testKeyStoreEntry(e.getValue(), e.getKey(), ks);
        }
    }


    public void testKeyStoreEntry(KeyStore.Entry entry, String alias, KeyStore ks) throws Exception {
        var payload = "Hello, world!".getBytes(StandardCharsets.UTF_8);

        if (entry instanceof SSHProvider.KeyPairEntry keypair) {
            log.info("Keypair entry {}", keypair);

            // Check that the key is also present
            var key = (PrivateKey) ks.getKey(alias, null);
            Assert.assertNotNull(key);
            Assert.assertEquals(key, keypair.privateKey());

            var entrytype = SSHPublicKey.fromJavaKey(keypair.publicKey()).getSSHType();
            var signaturetype = "ssh-rsa".equals(entrytype) ? "rsa-sha2-512" : entrytype;
            var nativesignaturetype = SSHSignature.SigConf.fromSSH(signaturetype).javasig;
            log.info("Key type: " + entrytype);
            log.info("Native signature: " + nativesignaturetype);
            log.info("SSH signature: " + signaturetype);

            if (!SSHSignature.SigConf.isFIDO(signaturetype)) {
                // test native sign
                var s = Signature.getInstance(nativesignaturetype, SSHProvider.NAME);
                Assert.assertEquals(s.getProvider().getName(), SSHProvider.NAME);
                s.initSign(key);
                s.update(payload);
                var result = s.sign();

                var verify = Signature.getInstance(nativesignaturetype);
                Assert.assertNotEquals(verify.getProvider().getName(), SSHProvider.NAME, "unexpected provider for native verification");
                verify.initVerify(((SSHPublicKey) keypair.publicKey()).getJavaKey());
                verify.update(payload);
                Assert.assertTrue(verify.verify(result), "Native verification failed");
            }

            // test ssh sign
            var s = Signature.getInstance(signaturetype);
            s.initSign(key);
            s.update(payload);
            var result2 = s.sign();

            // Verify via provider
            var verify = Signature.getInstance(signaturetype);
            verify.initVerify(keypair.publicKey());
            verify.update(payload);
            Assert.assertTrue(verify.verify(result2), "Provider SSH verification failed");
        } else if (entry instanceof KeyStore.PrivateKeyEntry pk) {
            log.info("Certificate entry: " + pk.getCertificate());
            // We can only have one certificate in chain
            Assert.assertEquals(pk.getCertificateChain().length, 1);
            Assert.assertEquals(pk.getCertificate().getPublicKey().getAlgorithm(), pk.getPrivateKey().getAlgorithm());
            // check that certificate is present
            var cert = ks.getCertificate(alias);
            Assert.assertNotNull(cert);
            Assert.assertEquals(cert, pk.getCertificate());

            // Make SSHSIG

            log.info("Generating signature...");
            var sshsig = Signature.getInstance("SSHSIG");
            // FIXME - we want the full identity there.
            sshsig.setParameter(new SSHSIGSigningParameters(pk.getCertificate().getPublicKey(), "file"));
            sshsig.initSign(pk.getPrivateKey());
            sshsig.update(payload);
            var signature = sshsig.sign();

            System.err.println("Verifying signature...");
            sshsig.setParameter(new SSHSIGVerificationParameters("file"));
            sshsig.initVerify(pk.getCertificate().getPublicKey());
            sshsig.update(payload);
            Assert.assertTrue(sshsig.verify(signature));
        } else {
            Assert.fail("Invalid entry type: " + entry.getClass().getSimpleName());
        }
    }


    @Test
    @Ignore
    public void listAllProviders() throws Exception {
        Security.addProvider(new SSHProvider());
        for (Provider provider : Security.getProviders()) {
            System.out.println(provider.getName());
            for (String key : provider.stringPropertyNames()) {
                System.out.println("\t" + key + "\t" + provider.getProperty(key));
            }
        }
    }
}
