import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import org.owasp.esapi.ESAPI;
import org.apache.commons.lang3.StringEscapeUtils;

public class Pinger {
    void runA(HttpServletRequest request) throws Exception {
        String host = "localhost";
        host = request.getParameter("host");
        Runtime.getRuntime().exec("ping -c 1 " + host); // zs-expect: CWE-78 ZS-JAVA-056
    }
}
