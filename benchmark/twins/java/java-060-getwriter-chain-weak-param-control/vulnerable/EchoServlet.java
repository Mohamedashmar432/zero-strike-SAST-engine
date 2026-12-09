import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class EchoServlet {
    void echo(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String q = request.getParameter("q");
        response.getWriter().println("<p>" + q + "</p>"); // zs-expect: CWE-79 ZS-JAVA-060
    }
}
