import java.sql.Connection;

public class AccountDao {
    void deactivate(Connection conn, String id) throws Exception {
        conn.createStatement().executeUpdate("UPDATE users SET active = 0 WHERE id = " + id);
    }
}
