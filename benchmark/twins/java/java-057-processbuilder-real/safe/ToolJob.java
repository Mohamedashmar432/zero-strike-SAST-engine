import javax.servlet.http.HttpServletRequest;


public class ToolJob {
    void run(HttpServletRequest request) throws Exception {
        String arg = request.getParameter("arg");
        new ProcessBuilder("ls", "-l").start();
    }
}
