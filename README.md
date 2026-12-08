# SSHProvider.java
[![MIT licensed](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/martinpaljak/java-ssh-provider/blob/main/LICENSE)
&nbsp;[![Latest release](https://img.shields.io/github/release/martinpaljak/java-ssh-provider.svg)](https://github.com/martinpaljak/java-ssh-provider/releases/latest)
&nbsp;[![Maven version](https://img.shields.io/maven-metadata/v?label=mvn.javacard.pro&metadataUrl=https%3A%2F%2Fmvn.javacard.pro%2Fpublic-snapshots%2Fpro%2Fjavacard%2Fssh-provider%2Fmaven-metadata.xml)](https://mvn.javacard.pro/)
&nbsp;[![Build status](https://github.com/martinpaljak/java-ssh-provider/actions/workflows/robot.yml/badge.svg?branch=main)](https://github.com/martinpaljak/java-ssh-provider/actions)
&nbsp;[![Made in Estonia](https://img.shields.io/badge/Made_in-Estonia-0072CE?style=flat&label=Made%20in&labelColor=black)](https://estonia.ee)


The missing key management bridge between (Open)SSH and Java worlds, with FIDO flavour. `SSHProvider` (a Java Security Provider) makes SSH **keys**, **certificates** and **signatures** first-class citizens in the Java ecosystem:
- access keys and certificates in any [compatible agent](https://www.rfc-editor.org/rfc/rfc9987) (as set in `$SSH_AUTH_SOCK`) via Java [`KeyStore`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/KeyStore.html)
- use hardware-backed agent keys with standard Java [`Signature`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/Signature.html) like normal keys
- verify and create [`SSHSIG`](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig) and raw SSH signature formats, also with [SSH certificates](https://datatracker.ietf.org/doc/draft-ietf-sshm-cert/) (including [webauthn signatures](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f#L222-L246))
- use existing OpenSSH [`allowed_signers`](https://man.openbsd.org/ssh-keygen.1#ALLOWED_SIGNERS) trust anchoring files (as used by Git, for example)

[Reproducible](https://reproducible-builds.org) 214K .jar with pure Java and _zero_ 3rd party dependencies.

> [!TIP]
> Sign easily with local hardware keys on remote machines with SSH agent forwarding ❤️

## How to use
There is also a longer [Tutorial](https://github.com/martinpaljak/java-ssh-provider/wiki/Tutorial) (WIP).
## Access keys in agent

Generate standard signatures with a key in hardware via `$SSH_AUTH_SOCK`

> [!NOTE]
> Keys are _reported_ by their public key fingerprint (same as shown by `ssh-add -l`) but can _also_ be addressed by full public key/certificate string (as shown by `ssh-add -L` or available in a `.pub` file).


```java
import pro.javacard.ssh.provider.SSHProvider;

Security.addProvider(new SSHProvider()); // Add the provider

KeyStore ks = KeyStore.getInstance("SSH"); // access $SSH_AUTH_SOCK

ks.load(null, null); // a password would send an "unlock" command to the agent (ssh-add -X)

// same output as "ssh-add -l"
for (String alias : Collections.list(ks.aliases())) {
    System.out.println(alias); // SHA256:5DmYCoIkCgEoOnbx3K+UXLhHVh8pX8GXgf7IS8i9QPo
}

String alias = "SHA256:5DmYCoIkCgEoOnbx3K+UXLhHVh8pX8GXgf7IS8i9QPo";

PrivateKey key = (PrivateKey) ks.getKey(alias);
Signature sig = Signature.getInstance("SHA256withECDSA", new SSHProvider());
sig.initSign(key);

// Continue as usual
```

> [!IMPORTANT]
> If a key has associated SSH certificate(s), a [KeyStore.PrivateKeyEntry](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/KeyStore.PrivateKeyEntry.html) with key + certificate will be available **with the hash of the certificate** (unlike OpenSSH/`ssh-add`, which reports certificates with the fingerprint of the key). `SSHProvider` supports multiple certificates per key. Certificates _without_ an available private key _will not_ be available via `KeyStore`.

### Verify a `SSHSIG` signature created with OpenSSH
After signing a file (`$ echo 'Hello, World!' > /tmp/helloworld.txt`) with OpenSSH:

```console
$ ssh-keygen -t ed25519 -f /tmp/id_ed25519 -N '' -C 'Test key'
$ ssh-keygen -Y sign -n file -f /tmp/id_ed25519 /tmp/helloworld.txt
```

Verify it with Java (or vice-versa):

```java
PublicKey pub = SSHIdentity.from(Paths.get("/tmp/id_ed25519.pub")).getKey();
byte[] signature = SSHSIG.fromArmored(Paths.get("/tmp/helloworld.txt.sig"));
Signature sig = Signature.getInstance("SSHSIG");
sig.setParameter(new SSHSIGVerificationParameters("file"));
sig.initVerify(pub);
sig.update(Files.readAllBytes(Paths.get("/tmp/helloworld.txt")))
Assert.assertTrue(sig.verify(signature));
```

## Supported algorithms
> [!NOTE]
> Supported key types are Ed25519, Ed448, ECDSA, RSA, ML-DSA and FIDO with Ed25519 and ECDSA. DSA keys are _actively rejected_.
> [Bouncy Castle](https://www.bouncycastle.org/java.html) on the class path is highly recommended, but not required: it adds ML-DSA to a JDK that lacks it (before Java 24).

- KeyStore `SSH`
- Signature of every [signature type](#signatures) below
- Signature `SSHSIG` (sign, verify)
- CertificateFactory `SSH`
- KeyFactory `SSH`
- OpenSSHPublicKeySpec (to/from OpenSSH string format (`~/.ssh/*.pub`))

### Identifiers
`name@domain` names belong to the owner of the domain ([RFC 4251](https://www.rfc-editor.org/rfc/rfc4251#section-6)). _Italic_ names are not recommended.

#### Keys

| Key type | Defined in |
| ---------- | ------------ |
| `ssh-rsa`<sup>1,2</sup> | [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253) |
| _`ecdsa-sha2-nistp256`_<sup>1,2</sup> | [RFC 5656](https://www.rfc-editor.org/rfc/rfc5656) |
| `ecdsa-sha2-nistp384`<sup>1,2</sup> | [RFC 5656](https://www.rfc-editor.org/rfc/rfc5656) |
| `ecdsa-sha2-nistp521`<sup>1,2</sup> | [RFC 5656](https://www.rfc-editor.org/rfc/rfc5656) |
| `ssh-ed25519`<sup>1,2</sup> | [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709) |
| `ssh-ed448` | [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709) |
| `ssh-mldsa-44` | [draft-sfluhrer-ssh-mldsa-08](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa-08) |
| `ssh-mldsa-65` | [draft-sfluhrer-ssh-mldsa-08](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa-08) |
| `ssh-mldsa-87` | [draft-sfluhrer-ssh-mldsa-08](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa-08) |
| _`sk-ecdsa-sha2-nistp256@openssh.com`_<sup>1,2</sup> | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `sk-ssh-ed25519@openssh.com`<sup>1,2</sup> | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `sk-ecdsa-sha2-nistp384@openssh.com` | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `sk-ecdsa-sha2-nistp521@hardssh.com` | here |
| `sk-ssh-ed448@hardssh.com` | here |
| `sk-ssh-mldsa-44@hardssh.com` | here |
| `sk-ssh-mldsa-65@hardssh.com` | here |
| `sk-ssh-mldsa-87@hardssh.com` | here |

#### Signatures

| Signature type | Key type | Java name | Defined in |
| ---------------- | ---------- | ----------- | ------------ |
| `rsa-sha2-256`<sup>1</sup> | `ssh-rsa` | `SHA256withRSA` | [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332) |
| `rsa-sha2-512`<sup>1</sup> | `ssh-rsa` | `SHA512withRSA` | [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332) |
| _`ecdsa-sha2-nistp256`_<sup>1</sup> | _`ecdsa-sha2-nistp256`_ | `SHA256withECDSA` | [RFC 5656](https://www.rfc-editor.org/rfc/rfc5656) |
| `ecdsa-sha2-nistp384`<sup>1</sup> | `ecdsa-sha2-nistp384` | `SHA384withECDSA` | [RFC 5656](https://www.rfc-editor.org/rfc/rfc5656) |
| `ecdsa-sha2-nistp521`<sup>1</sup> | `ecdsa-sha2-nistp521` | `SHA512withECDSA` | [RFC 5656](https://www.rfc-editor.org/rfc/rfc5656) |
| `ssh-ed25519`<sup>1</sup> | `ssh-ed25519` | `Ed25519` | [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709) |
| `ssh-ed448` | `ssh-ed448` | `Ed448` | [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709) |
| `ssh-mldsa-44` | `ssh-mldsa-44` | `ML-DSA-44` | [draft-sfluhrer-ssh-mldsa-08](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa-08) |
| `ssh-mldsa-65` | `ssh-mldsa-65` | `ML-DSA-65` | [draft-sfluhrer-ssh-mldsa-08](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa-08) |
| `ssh-mldsa-87` | `ssh-mldsa-87` | `ML-DSA-87` | [draft-sfluhrer-ssh-mldsa-08](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa-08) |
| _`sk-ecdsa-sha2-nistp256@openssh.com`_<sup>1</sup> | _`sk-ecdsa-sha2-nistp256@openssh.com`_ |  | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `sk-ssh-ed25519@openssh.com`<sup>1</sup> | `sk-ssh-ed25519@openssh.com` |  | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `sk-ecdsa-sha2-nistp384@openssh.com` | `sk-ecdsa-sha2-nistp384@openssh.com` |  | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `sk-ecdsa-sha2-nistp521@hardssh.com` | `sk-ecdsa-sha2-nistp521@hardssh.com` |  | here |
| `sk-ssh-ed448@hardssh.com` | `sk-ssh-ed448@hardssh.com` |  | here |
| `sk-ssh-mldsa-44@hardssh.com` | `sk-ssh-mldsa-44@hardssh.com` |  | here |
| `sk-ssh-mldsa-65@hardssh.com` | `sk-ssh-mldsa-65@hardssh.com` |  | here |
| `sk-ssh-mldsa-87@hardssh.com` | `sk-ssh-mldsa-87@hardssh.com` |  | here |
| _`webauthn-sk-ecdsa-sha2-nistp256@openssh.com`_<sup>1,3</sup> | _`sk-ecdsa-sha2-nistp256@openssh.com`_ |  | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `webauthn-sk-ssh-ed25519@openssh.com`<sup>3</sup> | `sk-ssh-ed25519@openssh.com` |  | here |
| `webauthn-sk-ecdsa-sha2-nistp384@openssh.com`<sup>3</sup> | `sk-ecdsa-sha2-nistp384@openssh.com` |  | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `webauthn-sk-ecdsa-sha2-nistp521@hardssh.com` | `sk-ecdsa-sha2-nistp521@hardssh.com` |  | here |
| `webauthn-sk-ssh-ed448@hardssh.com` | `sk-ssh-ed448@hardssh.com` |  | here |
| `webauthn-sk-ssh-mldsa-44@hardssh.com`<sup>3</sup> | `sk-ssh-mldsa-44@hardssh.com` |  | here |
| `webauthn-sk-ssh-mldsa-65@hardssh.com`<sup>3</sup> | `sk-ssh-mldsa-65@hardssh.com` |  | here |
| `webauthn-sk-ssh-mldsa-87@hardssh.com`<sup>3</sup> | `sk-ssh-mldsa-87@hardssh.com` |  | here |

Every signature type is a `Signature` of that name, and all verify. Plain types sign with any key; `sk-*` types sign with a key in the agent; `webauthn-sk-*` types only verify. A Java name is a `Signature` that signs with a key in the agent and gives the signature in the Java format.

#### Certificates

| Certificate type | Key type | Defined in |
| ------------------ | ---------- | ------------ |
| `ssh-rsa-cert-v01@openssh.com`<sup>1</sup> | `ssh-rsa` | [draft-ietf-sshm-cert](https://datatracker.ietf.org/doc/draft-ietf-sshm-cert/) |
| _`ecdsa-sha2-nistp256-cert-v01@openssh.com`_<sup>1</sup> | _`ecdsa-sha2-nistp256`_ | [draft-ietf-sshm-cert](https://datatracker.ietf.org/doc/draft-ietf-sshm-cert/) |
| `ecdsa-sha2-nistp384-cert-v01@openssh.com`<sup>1</sup> | `ecdsa-sha2-nistp384` | [draft-ietf-sshm-cert](https://datatracker.ietf.org/doc/draft-ietf-sshm-cert/) |
| `ecdsa-sha2-nistp521-cert-v01@openssh.com`<sup>1</sup> | `ecdsa-sha2-nistp521` | [draft-ietf-sshm-cert](https://datatracker.ietf.org/doc/draft-ietf-sshm-cert/) |
| `ssh-ed25519-cert-v01@openssh.com`<sup>1</sup> | `ssh-ed25519` | [draft-ietf-sshm-cert](https://datatracker.ietf.org/doc/draft-ietf-sshm-cert/) |
| `ssh-mldsa-44-cert-v01@golang.org` | `ssh-mldsa-44` | Go |
| `ssh-mldsa-65-cert-v01@golang.org` | `ssh-mldsa-65` | Go |
| `ssh-mldsa-87-cert-v01@golang.org` | `ssh-mldsa-87` | Go |
| _`sk-ecdsa-sha2-nistp256-cert-v01@openssh.com`_<sup>1</sup> | _`sk-ecdsa-sha2-nistp256@openssh.com`_ | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `sk-ssh-ed25519-cert-v01@openssh.com`<sup>1</sup> | `sk-ssh-ed25519@openssh.com` | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `sk-ecdsa-sha2-nistp384-cert-v01@openssh.com` | `sk-ecdsa-sha2-nistp384@openssh.com` | [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) |
| `sk-ecdsa-sha2-nistp521-cert-v01@hardssh.com` | `sk-ecdsa-sha2-nistp521@hardssh.com` | here |
| `sk-ssh-ed448-cert-v01@hardssh.com` | `sk-ssh-ed448@hardssh.com` | here |
| `sk-ssh-mldsa-44-cert-v01@hardssh.com` | `sk-ssh-mldsa-44@hardssh.com` | here |
| `sk-ssh-mldsa-65-cert-v01@hardssh.com` | `sk-ssh-mldsa-65@hardssh.com` | here |
| `sk-ssh-mldsa-87-cert-v01@hardssh.com` | `sk-ssh-mldsa-87@hardssh.com` | here |
| `x509v3-rsa2048-sha256` | `ssh-rsa` | [RFC 6187](https://www.rfc-editor.org/rfc/rfc6187) |
| _`x509v3-ecdsa-sha2-nistp256`_ | _`ecdsa-sha2-nistp256`_ | [RFC 6187](https://www.rfc-editor.org/rfc/rfc6187) |
| `x509v3-ecdsa-sha2-nistp384` | `ecdsa-sha2-nistp384` | [RFC 6187](https://www.rfc-editor.org/rfc/rfc6187) |
| `x509v3-ecdsa-sha2-nistp521` | `ecdsa-sha2-nistp521` | [RFC 6187](https://www.rfc-editor.org/rfc/rfc6187) |

`ssh-ed448` has no certificate type.

<sup>1</sup> Works with OpenSSH 10.6 (`ssh -Q key`, `ssh -Q sig`).<br>
<sup>2</sup> Accepted by GitHub as an [authentication or signing key](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/adding-a-new-ssh-key-to-your-github-account).<br>
<sup>3</sup> Made in Chrome 158 with a YubiKey (firmware 6.0 beta), verified here.

The `@hardssh.com` types use the [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) layouts of the `nistp256` types, with the signature of their own key type inside. Algorithms match [WebAuthn](https://www.w3.org/TR/webauthn-3/#sctn-alg-identifier) and [draft-vitap-ml-dsa-webauthn](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/).

Verification of a security key signature (`sk-*` and `webauthn-sk-*`) takes a `FIDOPolicy`.

| Policy | OpenSSH | Accepts a signature with |
|--------|---------|--------------------------|
| `FIDOPolicy.NONE` | `no-touch-required` | any flags |
| `FIDOPolicy.TOUCH` | default | user presence |
| `FIDOPolicy.VERIFY` | `verify-required` | user presence and user verification |

Build your own from these with `require(...)`, `forbid(...)`, `origin(...)` and `counter(...)`:

```java
var policy = FIDOPolicy.VERIFY.forbid(FIDOFlag.BACKED_UP).origin("https://example.com").counter(last);
```

Without `origin(...)`, a signature from any origin passes. With it, only a `webauthn-sk-*` signature from one of the given origins passes; a plain `sk-*` signature has no origin and fails.

Pass the policy to `SSHSIG.verify(namespace, hash, message, policy)` or `SSHSIGVerificationParameters(namespace, hash, policy)`. Without one, `FIDOPolicy.DEFAULT` (`TOUCH`) applies and a signature without touch fails with a `SignatureException`. The policy does not apply to other key types, nor to the signature of a security key CA on a certificate (same as OpenSSH).

`counter(last)` takes the last counter you saw from the key: the signature must have a higher one. With 0, the counter is not checked.

To act on a flag that the policy accepts, or to store the new counter, read it after verification:

```java
var signer = sshsig.verify("file", hash, message, FIDOPolicy.VERIFY.counter(last));
var assertion = sshsig.signature().fido().orElseThrow();
var backedUp = assertion.has(FIDOFlag.BACKED_UP);
last = assertion.counter();
```

> [!NOTE]
> [`SSHSIG`](https://datatracker.ietf.org/doc/draft-ietf-sshm-sshsig-format/) and [certificates](https://datatracker.ietf.org/doc/draft-ietf-sshm-cert/) carry the plain SSH signature of the key type. `SSHProvider` does this for every type listed, also where nobody else does yet: `ssh-ed448`, `ssh-mldsa-*` and all `webauthn-sk-*`.

## Installation

> [!IMPORTANT]
> Requires Java 21+ and currently targeting unices only.

With Maven:
```xml
<repositories>
    <repository>
        <id>javacard-pro</id>
        <url>https://mvn.javacard.pro/public/</url>
    </repository>
    <repository>
        <id>javacard-pro-snapshots</id>
        <url>https://mvn.javacard.pro/public-snapshots/</url>
    </repository>
</repositories>

<dependencies>
    <dependency>
        <groupId>pro.javacard</groupId>
        <artifactId>ssh-provider</artifactId>
        <version>26.09.05-SNAPSHOT</version>
    </dependency>
</dependencies>
```

## Agents
> [!TIP]
> `SSHProvider` does _not_ implement or handle plaintext private keys in any form _by design_.
>
> If you really _have_ to work with your plaintext keys from `~/.ssh`, add them to the standard OpenSSH `ssh-agent`.

`SSHProvider` is regularly tested with:

- [Secretive](https://github.com/maxgoedjen/secretive)
- [yubikey-agent](https://github.com/FiloSottile/yubikey-agent)
- [ssh-tpm-agent](https://github.com/Foxboron/ssh-tpm-agent)
- [OpenSSH ssh-agent](https://man.openbsd.org/ssh-agent)
- [YAUSA](https://github.com/martinpaljak/YAUSA)
- anything that follows [RFC 9987](https://www.rfc-editor.org/rfc/rfc9987)

## Other Java/SSH projects
`SSHProvider` was not created in vacuum, there is other software available.

Nothing from the existing open source universe fitted the approach and requirements for building [`HardSSH`](https://hardssh.com), thus `SSHProvider` was born as a minimal and fresh cleanroom implementation for modern Java. The Security Provider builds upon the SSH agent code in [YAUSA](https://github.com/martinpaljak/YAUSA), but is published and packaged separately, due to its generic and re-usable nature.

It reflects on quarter century of ~~pain~~ ~~experience~~ agony with smart cards, secure elements and hardware cryptography. Please don't ask about PKCS#11 (which you _can_ use via OpenSSH `ssh-agent`).

- http://www.jcraft.com/jsch/
- https://github.com/apache/mina-sshd
- https://github.com/eclipse-jgit/jgit/tree/master/org.eclipse.jgit.ssh.apache.agent
- https://github.com/eclipse-jgit/jgit/tree/master/org.eclipse.jgit.ssh.apache/src/org/eclipse/jgit/internal/signing/ssh
- https://github.com/profhenry/sshsig
- https://github.com/sshtools/maverick-synergy
- https://github.com/Tesco/ssh-certificates
- https://github.com/rkeene/ssh-agent-pkcs11

