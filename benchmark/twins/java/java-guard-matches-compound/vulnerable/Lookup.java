import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class Lookup {
    public void find(Connection conn, HttpServletRequest request, boolean debug) throws Exception {
        String id = request.getParameter("id");
        Statement stmt = conn.createStatement();
        if (id.matches("\\d+") || debug) {
            stmt.executeQuery("SELECT * FROM t WHERE id = " + id); // zs-expect: CWE-89
        }
    }
}
