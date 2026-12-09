

public class ToolJob {
    void run(String cmd) throws Exception {
        new ProcessBuilder("sh", "-c", cmd).start();
    }
}
