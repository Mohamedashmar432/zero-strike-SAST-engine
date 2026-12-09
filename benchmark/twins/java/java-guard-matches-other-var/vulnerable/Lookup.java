import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class Lookup {
    public void find(Connection conn, HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        String other = request.getParameter("other");
        Statement stmt = conn.createStatement();
        if (other.matches("\\d+")) {
            stmt.executeQuery("SELECT * FROM t WHERE id = " + id); // zs-expect: CWE-89
        }
    }
}
