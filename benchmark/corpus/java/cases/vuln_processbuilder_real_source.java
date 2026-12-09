import javax.servlet.http.HttpServletRequest;

public class VulnProcessBuilderRealSource {
    void handle(HttpServletRequest request) throws Exception {
        String cmd = request.getParameter("cmd");
        // ZS-JAVA-057: ProcessBuilder with a request-derived argument
        new ProcessBuilder("sh", "-c", cmd).start();
    }
}
