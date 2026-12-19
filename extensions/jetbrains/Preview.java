package agentguard;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

final class Preview {
    static String read(String root, String id) throws IOException {
        var cli = System.getenv("AGENTGUARD_CLI");
        if (cli == null || !Path.of(cli).isAbsolute())
            throw new IOException("Set AGENTGUARD_CLI to the absolute CLI path and restart the IDE.");
        var args = new ArrayList<>(List.of(cli, "preview", "--workspace", root));
        if (!id.isEmpty()) {
            if (!id.matches("[1-9][0-9]{0,18}")) throw new IOException("Enter a positive checkpoint number.");
            args.add(id);
        }
        var process = new ProcessBuilder(args).redirectErrorStream(true).start();
        var timeout = process.onExit().orTimeout(30, TimeUnit.SECONDS)
                .exceptionally(error -> process.destroyForcibly());
        try (var stream = process.getInputStream()) {
            var bytes = stream.readNBytes(1024 * 1024 + 1);
            if (bytes.length > 1024 * 1024) throw new IOException("Output exceeded 1 MiB.");
            if (process.waitFor() != 0) throw new IOException("Check the CLI and checkpoint number.");
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted.", error);
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }
}
