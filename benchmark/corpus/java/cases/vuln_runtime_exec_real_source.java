import javax.servlet.http.HttpServletRequest;

public class VulnRuntimeExecRealSource {
    void handle(HttpServletRequest request) throws Exception {
        String host = request.getParameter("host");
        // ZS-JAVA-056: Runtime.exec with a request-derived command
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}
