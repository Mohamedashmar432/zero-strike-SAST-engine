import javax.servlet.http.HttpServletRequest;


public class ToolJob {
    void run(HttpServletRequest request) throws Exception {
        String cmd = request.getParameter("cmd");
        new ProcessBuilder("sh", "-c", cmd).start(); // zs-expect: CWE-78 ZS-JAVA-057
    }
}
