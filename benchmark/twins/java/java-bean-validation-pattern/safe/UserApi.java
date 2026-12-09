import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

enum Plan { FREE, PRO }

class SignupForm {
    @Size(min = 3, max = 20)
    @Pattern(regexp = "[a-z0-9-]*", message = "lowercase letters, digits and dashes only")
    private String username;

    private Plan plan;

    public String getUsername() { return username; }
    public Plan getPlan() { return plan; }
}

@RestController
public class UserApi {
    private JdbcTemplate jdbcTemplate;

    @PostMapping("/signup")
    public String signup(@ModelAttribute @Valid SignupForm form, BindingResult errors) {
        if (errors.hasErrors()) {
            return "invalid";
        }
        jdbcTemplate.execute("CREATE SCHEMA " + form.getUsername());
        jdbcTemplate.execute("ALTER SCHEMA x SET PLAN " + form.getPlan());
        return "ok";
    }
}
