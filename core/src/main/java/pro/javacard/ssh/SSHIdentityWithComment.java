// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

import java.nio.ByteBuffer;
import java.util.Base64;
import java.util.Objects;
import java.util.regex.Pattern;

// An identity and the comment of the line or agent entry it came from; the comment is empty if there is none.
// It is not an identity itself.
public record SSHIdentityWithComment(SSHIdentity identity, String comment) {
    private static final Pattern LINE = Pattern.compile("^(\\S+)\\s+(\\S+)(?:\\s+(.*))?\\R?$");

    public SSHIdentityWithComment {
        Objects.requireNonNull(identity);
        Objects.requireNonNull(comment);
    }

    // Parses "type base64 [comment]", as in ~/.ssh/*.pub. These come from safe sources (local filesystem)
    public static SSHIdentityWithComment fromString(String line) {
        var matcher = LINE.matcher(line.trim());
        if (!matcher.matches()) {
            throw new IllegalArgumentException("Invalid identity line: " + line);
        }
        var identity = SSHIdentity.fromByteBuffer(ByteBuffer.wrap(Base64.getDecoder().decode(matcher.group(2))));
        if (!identity.getSSHType().equals(matcher.group(1))) {
            throw new IllegalArgumentException("mismatching key type: %s vs %s".formatted(matcher.group(1), identity.getSSHType()));
        }
        return new SSHIdentityWithComment(identity, matcher.group(3) == null ? "" : matcher.group(3));
    }

    public String asString() {
        return comment.isEmpty() ? identity.asString() : identity.asString() + " " + comment;
    }
}
