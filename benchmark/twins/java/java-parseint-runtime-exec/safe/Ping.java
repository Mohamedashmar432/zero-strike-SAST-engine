import javax.servlet.http.HttpServletRequest;

public class Ping {
    public void run(HttpServletRequest request) throws Exception {
        int count = Integer.parseInt(request.getParameter("count"));
        Runtime.getRuntime().exec("ping -c " + count + " localhost");
    }
}
