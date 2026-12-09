import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import org.owasp.esapi.ESAPI;
import org.apache.commons.lang3.StringEscapeUtils;

public class UserDao {
    Object find(Connection conn, HttpServletRequest request) throws Exception {
        String name = "guest";
        if (request.getParameter("custom") != null) {
            name = ESAPI.encoder().encodeForSQL(null, request.getParameter("name"));
        }
        Statement stmt = conn.createStatement();
        Object rows = stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        name = request.getParameter("other");
        System.out.println(name);
        return rows;
    }
}
