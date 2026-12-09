import javax.servlet.http.HttpServletRequest;

public class Formula {
    private PricingService service;

    public Object compute(HttpServletRequest request) {
        String code = request.getParameter("c");
        return service.evaluate(code);
    }
}
