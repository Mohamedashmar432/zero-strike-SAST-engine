import java.io.InputStream;
import java.net.URL;
import java.util.regex.Pattern;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class Fetcher {
    @PostMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        if (Pattern.matches("https?://.*", url)) {
            try (InputStream in = new URL(url).openStream()) { // zs-expect: CWE-918
                return new String(in.readAllBytes());
            }
        }
        return "no";
    }
}
