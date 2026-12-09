import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import org.owasp.esapi.ESAPI;
import org.apache.commons.lang3.StringEscapeUtils;

public class UserDao {
    Object find(Connection conn, HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        if (request.getParameter("custom") != null) {
            name = ESAPI.encoder().encodeForSQL(null, name);
        }
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'"); // zs-expect: CWE-89 ZS-JAVA-001
    }
}
