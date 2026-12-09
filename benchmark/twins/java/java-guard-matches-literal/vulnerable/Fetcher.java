import java.io.InputStream;
import java.net.URL;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class Fetcher {
    @PostMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        if (url.matches("http://.*")) {
            try (InputStream in = new URL(url).openStream()) { // zs-expect: CWE-918
                return new String(in.readAllBytes());
            }
        }
        return "no";
    }
}
