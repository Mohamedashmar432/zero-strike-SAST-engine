import javax.servlet.http.HttpServletRequest;
import org.mvel2.MVEL;

public class Formula {
    public Object compute(HttpServletRequest request) {
        String expr = request.getParameter("e");
        return MVEL.eval(expr); // zs-expect: CWE-94
    }
}
