import javax.servlet.http.HttpServletRequest;

public class Ping {
    public void run(HttpServletRequest request) throws Exception {
        String count = request.getParameter("count");
        Runtime.getRuntime().exec("ping -c " + count + " localhost"); // zs-expect: CWE-78
    }
}
