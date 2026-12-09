import java.sql.Connection;
import javax.servlet.http.HttpServletRequest;

public class VulnJdbcChainedRealSource {
    void handle(Connection conn, HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        // ZS-JAVA-058: chained createStatement().executeUpdate with concatenated query
        conn.createStatement().executeUpdate("UPDATE users SET active = 0 WHERE id = " + id);
    }
}
