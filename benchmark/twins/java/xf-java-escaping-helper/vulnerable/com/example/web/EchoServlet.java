package com.example.web;

import com.example.util.Esc;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class EchoServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        resp.getWriter().println("<p>" + Esc.clean(req.getParameter("q")) + "</p>");  // zs-expect: CWE-79
    }
}
