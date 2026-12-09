import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class EchoServlet {
    void echo(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String q = request.getParameter("q");
        response.getWriter().println("<p>" + org.apache.commons.text.StringEscapeUtils.escapeHtml4(q) + "</p>");
    }
}
