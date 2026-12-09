import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;

public class VulnJdbcTemplateExecute {
    private JdbcTemplate jdbcTemplate;

    void handle(HttpServletRequest request) {
        String name = request.getParameter("name");
        // ZS-JAVA-059 owns JdbcTemplate.execute; ZS-JAVA-037 no longer double-reports it
        jdbcTemplate.execute("CREATE SCHEMA " + name);
    }
}
