import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

// Length and presence constraints never clear: they do not restrict content.
class SizedForm {
    @NotBlank
    @Size(max = 10)
    private String username;

    public String getUsername() { return username; }
}

// A pattern that accepts any character is no sanitiser either.
class LooseForm {
    @Pattern(regexp = ".*")
    private String username;

    public String getUsername() { return username; }
}

// Only the constrained field is clean; the other one is request data.
class MixedForm {
    @Pattern(regexp = "[a-z0-9-]*")
    private String username;
    private String nickname;

    public String getUsername() { return username; }
    public String getNickname() { return nickname; }
}

@RestController
public class UserApi {
    private JdbcTemplate jdbcTemplate;

    @PostMapping("/sized")
    public String sized(@ModelAttribute @Valid SizedForm form, BindingResult errors) {
        if (errors.hasErrors()) {
            return "invalid";
        }
        jdbcTemplate.execute("CREATE SCHEMA " + form.getUsername()); // zs-expect: CWE-89 ZS-JAVA-059
        return "ok";
    }

    @PostMapping("/loose")
    public String loose(@ModelAttribute @Valid LooseForm form, BindingResult errors) {
        if (errors.hasErrors()) {
            return "invalid";
        }
        jdbcTemplate.execute("CREATE SCHEMA " + form.getUsername()); // zs-expect: CWE-89 ZS-JAVA-059
        return "ok";
    }

    @PostMapping("/mixed")
    public String mixed(@ModelAttribute @Valid MixedForm form, BindingResult errors) {
        if (errors.hasErrors()) {
            return "invalid";
        }
        jdbcTemplate.execute("CREATE SCHEMA " + form.getNickname()); // zs-expect: CWE-89 ZS-JAVA-059
        return "ok";
    }

    // The errors are collected but never inspected, so a bad value gets through.
    @PostMapping("/unchecked")
    public String unchecked(@ModelAttribute @Valid MixedForm form, BindingResult errors) {
        jdbcTemplate.execute("CREATE SCHEMA " + form.getUsername()); // zs-expect: CWE-89 ZS-JAVA-059
        return "ok";
    }
}
