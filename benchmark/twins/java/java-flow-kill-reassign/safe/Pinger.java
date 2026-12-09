import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import org.owasp.esapi.ESAPI;
import org.apache.commons.lang3.StringEscapeUtils;

public class Pinger {
    void runA(HttpServletRequest request) throws Exception {
        String host = request.getParameter("host");
        host = "localhost";
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    void runB(HttpServletRequest request) throws Exception {
        String target = "localhost";
        Runtime.getRuntime().exec("ping -c 1 " + target);
        target = request.getParameter("target");
        System.out.println(target);
    }
}
