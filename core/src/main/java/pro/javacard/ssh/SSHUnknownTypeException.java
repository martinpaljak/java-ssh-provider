// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

// A key, certificate or signature type name that is not handled here
public final class SSHUnknownTypeException extends IllegalArgumentException {
    private static final long serialVersionUID = 1L;
    private final String type;

    public SSHUnknownTypeException(String what, String type) {
        super("Unknown SSH %s type: %s".formatted(what, type));
        this.type = type;
    }

    public String type() {
        return type;
    }
}
