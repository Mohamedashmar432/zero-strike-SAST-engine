import javax.servlet.http.HttpServletRequest;


public class PingJob {
    void run(HttpServletRequest request) throws Exception {
        String host = request.getParameter("host");
        Runtime.getRuntime().exec("ping -c 1 " + host); // zs-expect: CWE-78 ZS-JAVA-056
    }
}
