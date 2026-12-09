import org.springframework.jdbc.core.JdbcTemplate;

public class UserRepo {
    private JdbcTemplate jdbcTemplate;

    void find(String name) {
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
