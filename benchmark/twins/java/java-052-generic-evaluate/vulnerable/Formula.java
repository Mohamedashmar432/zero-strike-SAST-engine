import javax.script.ScriptEngine;
import javax.servlet.http.HttpServletRequest;

public class Formula {
    private ScriptEngine scriptEngine;

    public Object compute(HttpServletRequest request) throws Exception {
        String expr = request.getParameter("e");
        return scriptEngine.eval(expr); // zs-expect: CWE-94
    }
}
