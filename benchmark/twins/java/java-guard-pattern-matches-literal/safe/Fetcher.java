import java.io.InputStream;
import java.net.URL;
import java.util.regex.Pattern;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class Fetcher {
    @PostMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        if (Pattern.matches("http://ifconfig\.pro", url)) {
            try (InputStream in = new URL(url).openStream()) {
                return new String(in.readAllBytes());
            }
        }
        return "no";
    }
}
