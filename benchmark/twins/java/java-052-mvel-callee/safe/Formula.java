import java.net.URI;
import javax.servlet.http.HttpServletRequest;
import org.slf4j.Logger;

public class Formula {
    private static final Logger log = null;

    public void describe(HttpServletRequest request) throws Exception {
        String lang = request.getParameter("lang");
        log.debug(lang);
        URI u = new URI(lang);
        System.out.println(lang);
    }
}
