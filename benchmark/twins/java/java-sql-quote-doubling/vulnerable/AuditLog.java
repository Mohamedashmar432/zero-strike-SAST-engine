import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class AuditLog {
    // Doubling quotes protects a quoted literal only: here the value is a number position.
    void bump(Connection conn, HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        id = id.replace("'", "''");
        String q = "UPDATE audit SET hits = hits + 1 WHERE id = " + id;
        Statement statement = conn.createStatement();
        statement.executeUpdate(q); // zs-expect: CWE-89 ZS-JAVA-058
    }

    // Replacing something other than the quote character is no protection.
    void other(Connection conn, HttpServletRequest request) throws Exception {
        String action = request.getParameter("action");
        action = action.replace("-", "_");
        String q = "INSERT INTO audit (action) VALUES ('" + action + "')";
        Statement statement = conn.createStatement();
        statement.executeUpdate(q); // zs-expect: CWE-89 ZS-JAVA-058
    }

    // The escaped value is used only in one place; the raw one is also concatenated.
    void both(Connection conn, HttpServletRequest request) throws Exception {
        String raw = request.getParameter("raw");
        String esc = raw.replace("'", "''");
        String q = "INSERT INTO audit (a, b) VALUES ('" + esc + "', '" + raw + "')";
        Statement statement = conn.createStatement();
        statement.executeUpdate(q); // zs-expect: CWE-89 ZS-JAVA-058
    }
}
