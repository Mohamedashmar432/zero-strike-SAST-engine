import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class VulnGetWriterChainedXss {
    void handle(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String q = request.getParameter("q");
        // ZS-JAVA-060: chained getWriter().println with an unescaped request value
        response.getWriter().println("<p>" + q + "</p>");
    }
}
