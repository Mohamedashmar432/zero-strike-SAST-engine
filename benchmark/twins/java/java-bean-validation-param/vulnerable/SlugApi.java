import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SlugApi {
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/sized")
    public String bySized(@RequestParam @NotBlank @Size(max = 10) String slug) {
        jdbcTemplate.execute("DROP SCHEMA " + slug); // zs-expect: CWE-89 ZS-JAVA-059
        return "ok";
    }

    @GetMapping("/loose")
    public String byLoose(@RequestParam @Pattern(regexp = ".*") String slug) {
        jdbcTemplate.execute("DROP SCHEMA " + slug); // zs-expect: CWE-89 ZS-JAVA-059
        return "ok";
    }

    @GetMapping("/dots")
    public String byDots(@RequestParam @Pattern(regexp = "[a-z0-9.]+") String slug) {
        jdbcTemplate.execute("DROP SCHEMA " + slug); // zs-expect: CWE-89 ZS-JAVA-059
        return "ok";
    }
}
