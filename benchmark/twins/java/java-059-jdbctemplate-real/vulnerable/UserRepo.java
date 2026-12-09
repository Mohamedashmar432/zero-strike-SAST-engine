import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;

public class UserRepo {
    private JdbcTemplate jdbcTemplate;

    void find(HttpServletRequest request) {
        String name = request.getParameter("name");
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'"); // zs-expect: CWE-89 ZS-JAVA-059
    }
}
