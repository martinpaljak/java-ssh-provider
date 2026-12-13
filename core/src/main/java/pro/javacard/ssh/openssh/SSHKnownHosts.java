// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.openssh;

import pro.javacard.ssh.SSHIdentity;
import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.utils.Helpers;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.*;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

// See https://man.openbsd.org/sshd.8#SSH_KNOWN_HOSTS_FILE_FORMAT
// See https://man.openbsd.org/ssh.1#VERIFYING_HOST_KEYS
public final class SSHKnownHosts {
    private static final Logger log = Logger.getLogger(SSHKnownHosts.class.getName());

    static final String CERT_AUTHORITY = "cert-authority";
    static final String REVOKED = "revoked";

    private static final Pattern PATTERN = Pattern.compile(
            "^(?:@(?<marker>\\S+)\\s+)?" +
                    "(?<hostnames>(?:\"[^\"\\s]+\"|\\S+)(?:,(?:\"[^\"\\s]+\"|\\S+))*)" +
                    "\\s+(?<keyType>\\S+)\\s+" +
                    "(?<key>\\S+)" +
                    "(?:\\s+(?<comment>.*))?$"
    );

    private final List<HostsFileEntry> entries;

    // Empty lines and lines that start with # are comments. A line that does not parse is skipped.
    public SSHKnownHosts(List<String> lines) {
        entries = Helpers.parseLines(lines, SSHKnownHosts::parseLine, log);
    }

    public List<HostsFileEntry> entries() {
        return entries;
    }

    public interface HostsFileEntry {
        boolean matches(String name);

        SSHIdentity key();
    }

    public List<HostsFileEntry> matchByName(String name) {
        return entries.stream().filter(e -> e.matches(name)).toList();
    }

    public static SSHKnownHosts parse(String s) throws IOException {
        return new SSHKnownHosts(s.lines().toList());
    }

    public static SSHKnownHosts load(Path p) throws IOException {
        return new SSHKnownHosts(Files.readAllLines(p));
    }


    public static HostsFileEntry parseLine(String line) {
        var matcher = PATTERN.matcher(line.trim());
        if (!matcher.matches()) {
            throw new IllegalArgumentException("does not match pattern: " + line);
        }

        var marker = matcher.group("marker");
        // Parse hostnames, handling quoted entries
        var hostnamesStr = matcher.group("hostnames");
        var keyTypeStr = matcher.group("keyType");
        var keyStr = matcher.group("key");

        if (hostnamesStr == null || keyTypeStr == null || keyStr == null) {
            throw new IllegalArgumentException("host/type/key is null: " + line);
        }

        var k = SSHPublicKey.ofTypeFromBytes(keyTypeStr, Helpers.base64(keyStr));

        if (hostnamesStr.startsWith("|1|")) {
            var parts = hostnamesStr.split("\\|");
            if (parts.length == 4) {  // Format: |1|salt|hash
                var salt = Base64.getDecoder().decode(parts[2]);
                var hash = Base64.getDecoder().decode(parts[3]);
                return new HashedHostEntry(1, salt, hash, k);
            } else {
                throw new IllegalArgumentException("invalid number of parts in hashed hostname");
            }
        } else {
            var hosts = Arrays.stream(hostnamesStr.split(","))
                    .map(SSHPatternMatcher::unquoteIfNeeded)
                    .toList();

            if (marker != null) {
                return switch (marker) {
                    case CERT_AUTHORITY -> new CertAuthorityEntry(hosts, k);
                    case REVOKED -> new RevokedKeyEntry(hosts, k);
                    default -> throw new IllegalArgumentException("unknown marker " + marker);
                };
            } else {
                return new KnownHostsEntry(hosts, k);
            }
        }
    }

    record HashedHostEntry(int version, byte[] salt, byte[] hash, SSHIdentity key) implements HostsFileEntry {
        @Override
        public boolean matches(String host) {
            try {
                var mac = Mac.getInstance("HmacSHA1");
                mac.init(new SecretKeySpec(salt, "HmacSHA1"));
                var computedHash = mac.doFinal(host.getBytes(StandardCharsets.US_ASCII));
                return Arrays.equals(hash, computedHash);
            } catch (GeneralSecurityException e) {
                throw new RuntimeException(e);
            }
        }
    }

    public record KnownHostsEntry(List<String> hosts, SSHIdentity key) implements HostsFileEntry {

        @Override
        public boolean matches(String name) {
            return SSHPatternMatcher.matches(name, hosts());
        }
    }

    public record RevokedKeyEntry(List<String> hosts, SSHIdentity key) implements HostsFileEntry {
        @Override
        public boolean matches(String name) {
            // TODO: implement
            return SSHPatternMatcher.matches(name, hosts());
        }
    }

    public record CertAuthorityEntry(List<String> hosts, SSHIdentity key) implements HostsFileEntry {
        @Override
        public boolean matches(String name) {
            // TODO: implement
            return SSHPatternMatcher.matches(name, hosts());
        }
    }

    public boolean isPattern(String s) {
        return s.contains("*") || s.contains("?");
    }

    public boolean isIP(String s) {
        return s.matches("^[0-9a-fA-F:.]+$");
    }

    public Set<String> findNames(SSHIdentity identity) {
        return entries.stream().filter(KnownHostsEntry.class::isInstance)
                .map(KnownHostsEntry.class::cast)
                .filter(h -> h.key().equals(identity))
                .map(KnownHostsEntry::hosts)
                .flatMap(List::stream).sorted((h1, h2) -> {
                    int t1 = isIP(h1) ? 1 : isPattern(h1) ? 2 : 0;
                    int t2 = isIP(h2) ? 1 : isPattern(h2) ? 2 : 0;
                    return t1 != t2 ? t1 - t2 : h2.length() - h1.length();
                }).collect(Collectors.toCollection(LinkedHashSet::new));
    }

    @Override
    public String toString() {
        // TLC: this .count() approach is not very efficient
        return "[known_hosts file with %d entries]".formatted(entries.size());
    }
}
