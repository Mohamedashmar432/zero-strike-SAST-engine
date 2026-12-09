import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class Lookup {
    public void find(Connection conn, HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        Statement stmt = conn.createStatement();
        if (id.matches("\\d+")) {
            System.out.println("numeric");
        } else {
            stmt.executeQuery("SELECT * FROM t WHERE id = " + id); // zs-expect: CWE-89
        }
    }
}
