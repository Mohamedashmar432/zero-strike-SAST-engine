import java.io.InputStream;
import java.net.URL;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class Fetcher {
    @PostMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        if (url.matches("http://ifconfig\.pro")) {
            try (InputStream in = new URL(url).openStream()) {
                return new String(in.readAllBytes());
            }
        }
        return "no";
    }
}
