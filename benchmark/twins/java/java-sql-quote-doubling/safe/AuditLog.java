import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class AuditLog {
    void record(Connection conn, HttpServletRequest request) throws Exception {
        String action = request.getParameter("action");
        action = action.replace("'", "''");
        String insertQuery = "INSERT INTO audit (action) VALUES ('" + action + "')";
        Statement statement = conn.createStatement();
        statement.executeUpdate(insertQuery);
    }

    void recordSwapped(Connection conn, HttpServletRequest request) throws Exception {
        String note = request.getParameter("note");
        String clean = note.replace('\'', '"');
        String swappedQuery = "INSERT INTO audit (note, at) VALUES ('" + clean + "', now())";
        Statement statement = conn.createStatement();
        statement.executeUpdate(swappedQuery);
    }
}
