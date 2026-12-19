package agentguard;

public final class PreviewSmoke {
    public static void main(String[] args) throws Exception {
        String history = Preview.read(args[0], "");
        if (!history.contains("session_start")) throw new AssertionError("Missing history");
        String id = history.split("\\s+")[0];
        if (!Preview.read(args[0], id).contains("Checkpoint " + id)) throw new AssertionError("Missing preview");
        try {
            Preview.read(args[0], "--help");
            throw new AssertionError("Expected invalid checkpoint rejection");
        } catch (java.io.IOException expected) {
            System.out.println("History, preview and invalid checkpoint checks passed");
        }
    }
}
