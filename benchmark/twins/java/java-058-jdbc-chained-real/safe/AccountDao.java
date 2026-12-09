import javax.servlet.http.HttpServletRequest;
import java.sql.Connection;

public class AccountDao {
    void deactivate(Connection conn, HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        java.sql.PreparedStatement ps = conn.prepareStatement("UPDATE users SET active = 0 WHERE id = ?");
        ps.setString(1, id);
        ps.executeUpdate();
    }
}
