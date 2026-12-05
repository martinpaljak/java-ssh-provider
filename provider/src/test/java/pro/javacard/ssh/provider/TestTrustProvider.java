// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.provider;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.testng.Assert;
import pro.javacard.ssh.SSHCertificate;
import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.SSHSigner;
import pro.javacard.ssh.dtbs.CertificatePayloadBuilder;
import pro.javacard.ssh.openssh.SSHSIG;
import pro.javacard.ssh.testing.TestUtils;
import org.testng.annotations.Test;
import pro.javacard.ssh.openssh.SSHAllowedSigners;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;

public class TestTrustProvider {
    private static final Logger log = LoggerFactory.getLogger(TestTrustProvider.class);

    static Instant atDate(String date) {
        return Clock.fixed(LocalDate.parse(date).atStartOfDay(ZoneOffset.UTC).toInstant(), ZoneOffset.UTC).instant();
    }

    @Test
    public void testTrustProvider1() throws Exception {
        var sample = """
                u:fine@*.example.com namespaces="r:root@*",valid-before="20251231",valid-after="20210101Z",cert-authority ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBLh2w1Q8jfitWPTzUwINX71d5KGEkvFXrN3G/G7+mxLgSBBhBYenX0sl+I6GAfBt/CsOCRsTIwKykb/CGZchtiY=
                g:admin@* namespaces="r:root@google.com",valid-before="20251231",valid-after="20210101Z" ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBLh2w1Q8jfitWPTzUwINX71d5KGEkvFXrN3G/G7+mxLgSBBhBYenX0sl+I6GAfBt/CsOCRsTIwKykb/CGZchtiY=
                """;

        var allowed = SSHAllowedSigners.parse(sample);
        var trust = new TrustProvider(allowed);

        var who = trust.whoCan("r:root@*", atDate("2022-02-14"));
        Assert.assertEquals(who.size(), 1);
        Assert.assertEquals(who.getFirst(), "u:fine@*.example.com");

        who = trust.whoCan("notexisting", atDate("2022-02-14"));
        Assert.assertEquals(who.size(), 0);

        who = trust.whoCan("r:root@google.com", atDate("2020-02-14"));
        Assert.assertEquals(who.size(), 0);


        who = trust.whoCan("r:root@google.com", atDate("2023-02-14"));
        Assert.assertEquals(who.size(), 2);

        who = trust.whoCan("r:root@google.com", atDate("2021-01-01").minusSeconds(1));
        Assert.assertEquals(who.size(), 0);

        var ca = TestUtils.makeKeyPair("secp256r1");
        var user = TestUtils.makeKeyPair("Ed25519");
        var cert = new CertificatePayloadBuilder()
                .publicKey(SSHPublicKey.fromJavaKey(user.getPublic()))
                .certType(SSHCertificate.Type.USER)
                .id("fine")
                .addPrincipal("u:fine@host.example.com")
                .after(atDate("2022-01-01"))
                .before(atDate("2024-01-01"))
                .sign(SSHSigner.softsign(ca)).get();
        var line = "u:fine@*.example.com namespaces=\"r:root@*\",valid-before=\"20251231Z\",valid-after=\"20210101Z\",cert-authority " + SSHPublicKey.fromJavaKey(ca.getPublic()).asString();
        var catrust = new TrustProvider(SSHAllowedSigners.parse(line));
        var sig = SSHSIG.sign(SSHSigner.signer(cert, data -> SSHSigner.softsign(user).sign(data).join()), "r:root@x", SSHSIG.Hash.SHA512, new byte[1]).get();
        Assert.assertTrue(catrust.can(sig, "r:root@x", atDate("2023-01-01")));
        Assert.assertFalse(catrust.can(sig, "r:root@x", atDate("2024-01-01")));
        Assert.assertFalse(catrust.can(sig, "r:root@x", atDate("2021-06-01")));
        Assert.assertFalse(catrust.can(sig, "other", atDate("2023-01-01")));
        Assert.assertFalse(trust.can(sig, "r:root@x", atDate("2023-01-01")));
    }
}
