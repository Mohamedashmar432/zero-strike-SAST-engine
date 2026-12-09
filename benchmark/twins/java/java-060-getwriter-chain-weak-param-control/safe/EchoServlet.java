import javax.servlet.http.HttpServletResponse;

public class EchoServlet {
    void echo(HttpServletResponse response, String q) throws Exception {
        response.getWriter().println("<p>" + q + "</p>");
    }
}
