import javax.servlet.http.HttpServletRequest;


public class PingJob {
    void run(HttpServletRequest request) throws Exception {
        String host = request.getParameter("host");
        Runtime.getRuntime().exec(new String[] {"ping", "-c", "1", Integer.toString(Integer.parseInt(host))});
    }
}
