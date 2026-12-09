import javax.servlet.http.HttpServletRequest;
import java.sql.Connection;

public class AccountDao {
    void deactivate(Connection conn, HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        conn.createStatement().executeUpdate("UPDATE users SET active = 0 WHERE id = " + id); // zs-expect: CWE-89 ZS-JAVA-058
    }
}
