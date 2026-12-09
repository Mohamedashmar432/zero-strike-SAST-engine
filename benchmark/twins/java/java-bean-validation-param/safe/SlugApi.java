import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Pattern;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

enum Tier { GOLD, SILVER }

@RestController
public class SlugApi {
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/slug")
    public String bySlug(@RequestParam @Pattern(regexp = "[a-z0-9-]+") String slug) {
        jdbcTemplate.execute("DROP SCHEMA " + slug);
        return "ok";
    }

    @GetMapping("/tier")
    public String byTier(@RequestParam Tier tier) {
        jdbcTemplate.execute("DROP SCHEMA " + tier);
        return "ok";
    }
}
