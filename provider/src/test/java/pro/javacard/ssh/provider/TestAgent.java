// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.provider;

import pro.javacard.ssh.SSHSigner;
import pro.javacard.ssh.agent.Sockets;
import pro.javacard.ssh.agent.messages.AgentMessage;
import pro.javacard.ssh.agent.messages.IdentitiesAnswer;
import pro.javacard.ssh.agent.messages.SignRequest;
import pro.javacard.ssh.agent.messages.SignResponse;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

final class TestAgent implements AutoCloseable {
    final Path socket;
    private final ServerSocketChannel server;
    private final List<SSHSigner> signers;

    TestAgent(List<SSHSigner> signers) throws IOException {
        this.signers = signers;
        socket = Files.createTempDirectory("agent").resolve("s");
        server = Sockets.start(socket);
        var t = new Thread(this::serve, "test-agent");
        t.setDaemon(true);
        t.start();
    }

    private void serve() {
        while (server.isOpen()) {
            try (var channel = server.accept()) {
                while (true) {
                    Sockets.writeMessage(channel, handle(Sockets.readMessage(channel)));
                }
            } catch (IOException | RuntimeException e) {
                Thread.onSpinWait();
            }
        }
    }

    private ByteBuffer handle(ByteBuffer buffer) {
        return switch (AgentMessage.identify(buffer)) {
            case AgentMessage.SSH_AGENTC_REQUEST_IDENTITIES ->
                    AgentMessage.construct(new IdentitiesAnswer(signers.stream().map(s -> s.identity().withComment("test")).toList()));
            case AgentMessage.SSH_AGENTC_SIGN_REQUEST -> {
                var request = SignRequest.fromByteBuffer(buffer);
                yield signers.stream()
                        .filter(s -> s.identity().getKey().equals(request.getIdentity().getKey()))
                        .findFirst()
                        .map(s -> AgentMessage.construct(new SignResponse(s.sign(request.getParsed().dtbs()).join())))
                        .orElseGet(AgentMessage::failure);
            }
            default -> AgentMessage.failure();
        };
    }

    @Override
    public void close() throws IOException {
        server.close();
        Files.deleteIfExists(socket);
        Files.deleteIfExists(socket.getParent());
    }
}
