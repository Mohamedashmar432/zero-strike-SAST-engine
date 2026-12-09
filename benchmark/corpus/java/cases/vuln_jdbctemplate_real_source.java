import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;

public class VulnJdbcTemplateRealSource {
    private JdbcTemplate jdbcTemplate;

    void handle(HttpServletRequest request) {
        String name = request.getParameter("name");
        // ZS-JAVA-059: JdbcTemplate query with concatenated SQL
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
