package com.example.web;

import com.example.facade.UserFacade;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class UserServlet extends HttpServlet {
    private final UserFacade facade = new UserFacade();

    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        facade.lookup(req.getParameter("id"));
    }
}
